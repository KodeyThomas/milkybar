//! WS18 M8a: tags and lifting. Each section 4.3 rule lifts to its node and passes its concrete
//! check, each branch rule gives its constraint or guard, and each case that gives `UNKNOWN`
//! has a fixture.

use milkybar_symvm::{Group, Input, Lift, Node, Reason, Tag, Unknown, Val, lift, lift_paths};
use milkybar_vm::asm::Program;
use milkybar_vm::opcode::{self, Isa};
use milkybar_vm::precompile;
use milkybar_vm::{Outcome, Profile, U256, VerifiedArtifact};

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&b)
}

const ED_P: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";
const ED_D: &str = "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3";
const ED_L: &str = "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed";
const ED_BX: &str = "216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a";
const ED_BY: &str = "6666666666666666666666666666666666666666666666666666666666666658";
const SECP_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const SECP_N: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
const SECP_GX: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const SECP_GY: &str = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

fn ed() -> Group {
    let p = hex(ED_P);
    let desc = [p, p.wrapping_sub(U256::ONE), hex(ED_D)];
    Group::new(hex(ED_L), desc, &[[hex(ED_BX), hex(ED_BY)]]).unwrap()
}

fn secp() -> Group {
    let desc = [hex(SECP_P), U256::ZERO, U256::from_u64(7)];
    Group::new(hex(SECP_N), desc, &[[hex(SECP_GX), hex(SECP_GY)]]).unwrap()
}

/// The Ed25519 base point's extended coordinates, and those of `2B`.
fn base() -> Vec<U256> {
    let (x, y) = (hex(ED_BX), hex(ED_BY));
    vec![x, y, U256::ONE, x.mulmod(y, hex(ED_P))]
}

/// `2B`, from the precompile itself: only an input here.
fn two_base() -> Vec<U256> {
    double(base())
}

fn double(point: Vec<U256>) -> Vec<U256> {
    let p = hex(ED_P);
    let words: Vec<U256> = point
        .into_iter()
        .chain([p, p.wrapping_sub(U256::ONE), hex(ED_D)])
        .collect();
    let (out, ok) = precompile::run_op(precompile::EC_DBL, precompile::TE_256, &words);
    assert!(ok);
    out.to_vec()
}

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

const FIXTURES: &str = r#"
const P: u256 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;
const L: u256 = 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EDu256;
const D: u256 = 0x52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3u256;
const SP: u256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fu256;

fn ed_desc() -> PrimCurve {
    return PrimCurve { p: P, a: P - 1u256, b: D };
}

fn sw_desc() -> PrimCurve {
    return PrimCurve { p: SP, a: 0u256, b: 7u256 };
}

fn smul(k: u256, x: u256, y: u256, z: u256, t: u256) -> u256 {
    let r = prim_te_smul(ed_desc(), k, PrimTe { x: x, y: y, z: z, t: t });
    assert(r.ok);
    let s = prim_te_add(ed_desc(), r.p, prim_te_dbl(ed_desc(), r.p).p);
    let n = prim_te_neg(ed_desc(), s.p);
    let a = prim_te_to_affine(ed_desc(), n.p);
    return a.p.x;
}

fn field(a: u256, b: u256) -> u256 {
    let s = prim_fadd(L, a, b).v;
    let m = prim_fmul(L, s, a).v;
    let i = prim_finv(L, m);
    assert(i.ok);
    let c = prim_fpow(L, i.v, 3u256).v;
    let d = prim_fsqr(L, prim_fneg(L, c).v).v;
    return prim_fsub(L, d, b).v;
}

fn sweq(k: u256, x: u256, y: u256, z: u256) -> u256 {
    let g = PrimSw { x: x, y: y, z: z };
    let r = prim_sw_smul(sw_desc(), k, g);
    let a = prim_sw_to_affine(sw_desc(), r.p);
    if prim_sw_eq(sw_desc(), a.p, g) {
        return 1u256;
    }
    return 2u256;
}

fn eq_assert(a: u256, b: u256) -> u256 {
    assert(a == b);
    return a;
}

fn eq_guard(a: u256, b: u256) -> u256 {
    if a == b {
        return 1u256;
    }
    return 2u256;
}

fn inv_guard(a: u256) -> u256 {
    if a == 0u256 {
        return 0u256;
    }
    return a % L;
}

fn eq_loop(a: u256, b: u256) -> u256 {
    let mut n = 0u256;
    for i in 0..3u64 {
        if a == b {
            n = n + 1u256;
        }
    }
    return n;
}

fn bits(a: u256) -> u256 {
    if (a & 1u256) == 1u256 {
        return 1u256;
    }
    return 2u256;
}

fn id(x: u256) -> u256 {
    return x;
}

fn call_opaque(a: u256) -> u256 {
    return id(a >> 1u64);
}

fn xop_opaque(a: u256) -> u256 {
    return prim_fadd(L, a >> 1u64, 1u256).v;
}

fn out_opaque(a: u256) -> u256 {
    return a >> 1u64;
}

fn split(x: u256, y: u256, z: u256, t: u256) -> u256 {
    return prim_te_dbl(ed_desc(), PrimTe { x: x, y: y, z: z, t: 0u256 }).p.x;
}

fn bytes_eq(a: [u8; 4], b: [u8; 4]) -> u256 {
    assert(a == b);
    return 7u256;
}

fn bytes_eq_window(a: [u8; 8], b: [u8; 4]) -> u256 {
    let mut w: [u8; 4] = [0u8; 4];
    for i in 0..4u64 { w[i] = a[4u64 + i]; }
    assert(b == w);
    return 7u256;
}

fn bytes_eq_reversed(a: [u8; 8], b: [u8; 4]) -> u256 {
    let mut w: [u8; 4] = [0u8; 4];
    for i in 0..4u64 { w[i] = a[7u64 - i]; }
    assert(b == w);
    return 7u256;
}
"#;

fn fixture(entry: &str) -> (VerifiedArtifact, usize) {
    let prims = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lib/lang/prims.mb"
    ))
    .unwrap();
    let source = milkybar_lang::stdlib::strip_tests(&prims) + FIXTURES;
    let program = milkybar_lang::compile(&source).expect("compiles");
    let l = milkybar_lower::lower_program(&program, entry, &profile()).expect("lowers");
    (l.artifact, l.entry)
}

fn run(entry: &str, group: &Group, inputs: &[Input]) -> Result<Lift, Unknown> {
    let (artifact, e) = fixture(entry);
    lift(&artifact, e, inputs, group, &[], &profile()).expect("runs")
}

fn reason(entry: &str, group: &Group, inputs: &[Input]) -> Reason {
    run(entry, group, inputs).expect_err("UNKNOWN").reason
}

fn clear(words: &[U256]) -> Vec<Input> {
    words.iter().map(|&w| Input::Clear(w)).collect()
}

fn scalar(n: u64) -> Input {
    Input::Scalar(U256::from_u64(n))
}

/// The node at `t`, which must tag a whole word or coordinate.
fn node_of(l: &Lift, t: Tag) -> &Node {
    match t {
        Tag::Whole(n) | Tag::Coord(n, _) => &l.nodes[n as usize].0,
        other => panic!("not a node: {other:?}"),
    }
}

fn success(l: &Lift) -> &[u8] {
    match &l.outcome {
        Outcome::Success { output, .. } => output,
        other => panic!("{other:?}"),
    }
}

#[test]
fn group_ops_lift_to_point_nodes() {
    let g = ed();
    let inputs: Vec<Input> = [scalar(5)].into_iter().chain(clear(&base())).collect();
    let l = run("smul", &g, &inputs).unwrap();
    assert_eq!(success(&l).len(), 32);
    // The affine x of -(5B + 10B): the identity on the term, so the output names PointNeg.
    assert_eq!(l.output[0].word, l.output[31].word);
    let Node::PointNeg(s) = node_of(&l, l.output[0].word) else {
        panic!("{:?}", l.output[0]);
    };
    let Node::PointAdd(r, d) = &l.nodes[*s as usize].0 else {
        panic!()
    };
    assert!(matches!(&l.nodes[*d as usize].0, Node::PointDbl(x) if x == r));
    let Node::Msm(terms) = &l.nodes[*r as usize].0 else {
        panic!()
    };
    let (k, p) = terms[0];
    assert_eq!(l.nodes[k as usize].0, Node::Input(0));
    assert_eq!(l.nodes[p as usize].0, Node::Generator(0));
    // A point input in place of the generator, with a constant scalar.
    let mut inputs = vec![scalar(3)];
    inputs.push(Input::Point(two_base()));
    let l = run("smul", &g, &inputs).unwrap();
    assert!(
        l.nodes
            .iter()
            .any(|(n, _)| matches!(n, Node::Msm(t) if t.len() == 1))
    );
    // The status of every modelled op is clear, so `assert(r.ok)` adds nothing.
    assert!(l.constraints.is_empty() && l.guards.is_empty());
}

#[test]
fn scalar_ops_lift_and_inv_status_is_a_constraint() {
    let l = run("field", &ed(), &[scalar(6), scalar(7)]).unwrap();
    let kinds: Vec<&Node> = l.nodes.iter().map(|(n, _)| n).collect();
    for want in ["Add", "Mul", "Inv", "NonZero", "Pow", "Neg", "Sub"] {
        assert!(
            kinds.iter().any(|n| format!("{n:?}").starts_with(want)),
            "{want} in {kinds:?}"
        );
    }
    let [(nz, true)] = l.constraints[..] else {
        panic!("{:?}", l.constraints);
    };
    assert!(matches!(
        l.nodes[nz as usize],
        (Node::NonZero(_), Val::Bool(true))
    ));
    let Node::Sub(..) = node_of(&l, l.output[0].word) else {
        panic!("{:?}", l.output[0]);
    };
}

#[test]
fn weierstrass_eq_is_a_bool_node_and_its_branch_a_guard() {
    let g = secp();
    let g0 = [hex(SECP_GX), hex(SECP_GY), U256::ONE];
    let inputs: Vec<Input> = [scalar(1)].into_iter().chain(clear(&g0)).collect();
    let l = run("sweq", &g, &inputs).unwrap();
    let [(eq, true)] = l.guards[..] else {
        panic!("{:?}", l.guards);
    };
    // `EC_TO_AFFINE` is the identity on the term: the Eq compares the Msm node itself.
    let (Node::Eq(a, b), Val::Bool(true)) = &l.nodes[eq as usize] else {
        panic!("{:?}", l.nodes[eq as usize]);
    };
    assert!(matches!(l.nodes[*a as usize].0, Node::Msm(_)));
    assert_eq!(l.nodes[*b as usize].0, Node::Generator(0));
}

#[test]
fn branch_rules() {
    let g = ed();
    let eq = |l: &Lift, n: u32| matches!(l.nodes[n as usize].0, Node::Eq(..));
    let l = run("eq_assert", &g, &[scalar(4), scalar(4)]).unwrap();
    assert!(matches!(l.constraints[..], [(n, true)] if eq(&l, n)) && l.guards.is_empty());
    let l = run("eq_guard", &g, &[scalar(4), scalar(5)]).unwrap();
    assert!(matches!(l.guards[..], [(n, false)] if eq(&l, n)) && l.constraints.is_empty());
    // A scalar against a constant word is an Eq with the constant, and a scalar reduced
    // by the group order is itself (`inv`'s zero check and `powmod`'s `a % m`).
    let l = run("inv_guard", &g, &[scalar(4)]).unwrap();
    let [(n, false)] = l.guards[..] else {
        panic!("{:?}", l.guards)
    };
    let Node::Eq(x, y) = l.nodes[n as usize].0 else {
        panic!("{:?}", l.nodes[n as usize])
    };
    assert!(matches!(l.nodes[y as usize].0, Node::Const(c) if c == U256::ZERO));
    assert!(
        l.output
            .iter()
            .all(|b| matches!(b.word, Tag::Whole(m) | Tag::Byte(m, _) if m == x))
    );
    // An assert that fails: the run rejects, and the constraint it broke is false here.
    let l = run("eq_assert", &g, &[scalar(4), scalar(5)]).unwrap();
    assert!(matches!(l.outcome, Outcome::Revert { .. }));
    assert!(matches!(l.constraints[..], [(n, true)] if eq(&l, n)));
    assert_eq!(l.nodes[l.constraints[0].0 as usize].1, Val::Bool(false));
    // `[u8; 4] ==`: the AND chain over every byte part is one Eq node.
    let b = || Input::Bytes(vec![1, 2, 3, 4]);
    let l = run("bytes_eq", &g, &[b(), b()]).unwrap();
    assert!(matches!(l.constraints[..], [(n, true)] if eq(&l, n)));
    assert!(l.output.iter().all(|b| b.word == Tag::Clear));
    // Against bytes `4..8` of a longer value, as a role compares a state field: an Eq of the
    // shorter value and that window of the longer one, in source order.
    let long = || Input::Bytes(vec![9, 9, 9, 9, 1, 2, 3, 4]);
    let l = run("bytes_eq_window", &g, &[long(), b()]).unwrap();
    let [(n, true)] = l.constraints[..] else {
        panic!("{:?}", l.constraints)
    };
    let Node::Eq(x, y) = l.nodes[n as usize].0 else {
        panic!("{:?}", l.nodes[n as usize])
    };
    assert!(matches!(l.nodes[x as usize].0, Node::Input(1)));
    assert!(matches!(l.nodes[y as usize].0, Node::Slice(_, 4, 4)));
    assert_eq!(l.nodes[n as usize].1, Val::Bool(true));
    // Bytes compared at different offsets are no window: the branch is on an unmodelled value.
    assert_eq!(
        reason("bytes_eq_reversed", &g, &[long(), b()]),
        Reason::BranchOnUnmodelled
    );
}

#[test]
fn lift_paths_collects_both_branches_and_enforces_cap() {
    let g = ed();
    let (artifact, e) = fixture("eq_guard");
    let same = vec![scalar(4), scalar(4)];
    let diff = vec![scalar(4), scalar(5)];
    let same2 = vec![scalar(7), scalar(7)];
    let leaves = lift_paths(
        &artifact,
        e,
        &same,
        &[diff.clone(), same2.clone()],
        &g,
        &[],
        &profile(),
        2,
    )
    .expect("runs")
    .expect("both paths lift");
    assert_eq!(leaves.len(), 2);
    assert!(matches!(leaves[0].guards[..], [(_, true)]));
    assert!(matches!(leaves[1].guards[..], [(_, false)]));
    // A cap of 1 rejects the second distinct guard path with PathLimit.
    let err = lift_paths(&artifact, e, &same, &[diff], &g, &[], &profile(), 1)
        .expect("runs")
        .expect_err("PathLimit");
    assert_eq!(err.reason, Reason::PathLimit);
}

#[test]
fn every_unknown_rule_has_a_fixture() {
    let g = ed();
    let s = |n| scalar(n);
    assert_eq!(reason("eq_loop", &g, &[s(1), s(2)]), Reason::LoopOnSymbolic);
    assert_eq!(reason("bits", &g, &[s(3)]), Reason::BranchOnUnmodelled);
    assert_eq!(
        reason("call_opaque", &g, &[s(3)]),
        Reason::OpaqueCallArgument
    );
    assert_eq!(reason("xop_opaque", &g, &[s(3)]), Reason::OpaqueXopOperand);
    assert_eq!(reason("out_opaque", &g, &[s(3)]), Reason::OpaqueOutput);
    let split = [s(1), s(2), s(3), s(4)];
    assert_eq!(reason("split", &g, &split), Reason::SplitPoint);
    // A constant point is a small combination of the generators (`2·G`), or `ConstantPoint`.
    let constant: Vec<Input> = [s(5)].into_iter().chain(clear(&two_base())).collect();
    assert!(run("smul", &g, &constant).is_ok());
    let eight = double(double(two_base()));
    let constant: Vec<Input> = [s(5)].into_iter().chain(clear(&eight)).collect();
    assert_eq!(reason("smul", &g, &constant), Reason::ConstantPoint);
    assert_eq!(
        reason("eq_guard", &g, &[Input::Scalar(hex(ED_L)), s(1)]),
        Reason::BadInput
    );
    let mut bad = base();
    bad[3] = U256::ONE;
    let inputs: Vec<Input> = [s(5), Input::Point(bad)].into_iter().collect();
    assert_eq!(reason("smul", &g, &inputs), Reason::BadInput);
    // A memory offset derived from an input: `MLOAD` at the argument.
    let mut prog = Program::with_isa(Isa::V2);
    prog.func(1, 0)
        .op(opcode::MLOAD)
        .op(opcode::POP)
        .op(opcode::STOP);
    let artifact = prog.build(&profile(), Some(0)).expect("verifies");
    let r = lift(&artifact, 0, &[s(64)], &g, &[], &profile()).expect("runs");
    assert_eq!(r.unwrap_err().reason, Reason::SymbolicAddress);
}

#[test]
fn unmodelled_ops_on_tags_are_opaque_and_clear_stays_clear() {
    let g = ed();
    // `bits` on a constant: every word clear, so the branch is followed.
    let l = run("bits", &g, &[Input::Clear(U256::from_u64(3))]).unwrap();
    assert!(l.nodes.is_empty() && l.output.iter().all(|b| b.word == Tag::Clear));
}
