//! Artifact shape, determinism and source-map checks.

mod common;

use common::compile_ok;
use milkybar_lang::Span;
use milkybar_lang::ir::Program;
use milkybar_lower::{Lowered, lower_program};
use milkybar_vm::Outcome as VmOutcome;
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{Profile, RevertOrigin};

fn profile() -> Profile {
    Profile::researcher(1_000_000)
}

fn lower_ok(program: &Program, entry: &str) -> Lowered {
    match lower_program(program, entry, &profile()) {
        Ok(lowered) => lowered,
        Err(errors) => panic!("lowering failed: {errors:?}"),
    }
}

const SOURCE: &str = r#"
fn step(a: u64) -> u64 {
    assert(a != 0u64);
    return a + 1u64;
}
fn entry(a: u64) -> u64 {
    return step(step(a));
}
"#;

#[test]
fn lowering_is_deterministic() {
    let program = compile_ok(SOURCE);
    let first = lower_ok(&program, "entry");
    let second = lower_ok(&program, "entry");
    assert_eq!(first.bytes, second.bytes);
    assert_eq!(
        first.artifact.artifact_hash(),
        second.artifact.artifact_hash()
    );
    assert_eq!(first.rejection_tags, second.rejection_tags);
    assert_eq!(first.source_map, second.source_map);
}

#[test]
fn wrapper_is_the_zero_result_entry() {
    let program = compile_ok(SOURCE);
    let lowered = lower_ok(&program, "entry");
    let wrapper = lowered.functions.last().expect("the wrapper is listed");
    assert_eq!(lowered.entry, wrapper.vm_index);
    assert!(wrapper.is_wrapper);
    assert_eq!(wrapper.nrets, 0);
    assert_eq!(lowered.artifact.funcs()[lowered.entry].nrets, 0);
    assert_eq!(lowered.artifact.funcs()[lowered.source_entry].nrets, 1);
    assert_eq!(lowered.function("entry").unwrap().nrets, 1);
    assert_eq!(lowered.function("step").unwrap().nargs, 1);
    assert!(
        lowered.functions[..lowered.functions.len() - 1]
            .iter()
            .all(|func| !func.is_wrapper)
    );
}

#[test]
fn source_map_entries_are_sorted_and_inside_their_regions() {
    let program = compile_ok(SOURCE);
    let lowered = lower_ok(&program, "entry");
    assert!(!lowered.source_map.is_empty());
    for window in lowered.source_map.windows(2) {
        let left = (window[0].function, window[0].pc);
        let right = (window[1].function, window[1].pc);
        assert!(
            left <= right,
            "source map is not sorted: {left:?} > {right:?}"
        );
    }
    for pos in &lowered.source_map {
        assert!(
            pos.function < lowered.functions.len(),
            "source-map function {} is not in the function list",
            pos.function
        );
        assert_eq!(
            lowered.functions[pos.function].vm_index, pos.function,
            "function list and VM table disagree at index {}",
            pos.function
        );
        let func = &lowered.artifact.funcs()[pos.function];
        assert!(
            pos.pc >= func.entry_pc,
            "pc {} before function {} entry {}",
            pos.pc,
            pos.function,
            func.entry_pc
        );
        assert!(
            pos.pc < lowered.artifact.region_end(pos.function),
            "pc {} outside function {} region",
            pos.pc,
            pos.function
        );
    }
}

#[test]
fn assert_tags_have_source_map_entries() {
    let program = compile_ok(SOURCE);
    let lowered = lower_ok(&program, "entry");
    assert_eq!(lowered.rejection_tags.len(), 1);
    let tag = &lowered.rejection_tags[0];
    let vm_index = lowered.function(&tag.function).unwrap().vm_index;
    assert!(
        lowered
            .source_map
            .iter()
            .any(|pos| pos.function == vm_index && pos.span == tag.span)
    );
    // A `vm-isa-1` tag is unique in the artifact, whatever the origin.
    let origin = |function| RevertOrigin {
        function,
        offset: 0,
    };
    let word = VmU256::from_u64(tag.tag);
    assert_eq!(tag.scope, None);
    assert_eq!(
        lowered.rejection_tag(origin(lowered.entry as u32), word),
        Some(tag)
    );
    assert!(
        lowered
            .rejection_tag(origin(vm_index as u32), VmU256::from_u64(tag.tag + 1))
            .is_none()
    );
}

#[test]
fn exposed_bytes_are_the_verified_artifact() {
    let program = compile_ok(SOURCE);
    let lowered = lower_ok(&program, "entry");
    let reverified = milkybar_vm::verify(&lowered.bytes, &profile(), Some(lowered.entry))
        .expect("exposed bytes re-verify");
    assert_eq!(reverified.artifact_hash(), lowered.artifact.artifact_hash());
}

#[test]
fn functions_cover_the_vm_table_in_order() {
    let program = compile_ok(SOURCE);
    let lowered = lower_ok(&program, "entry");
    let names: Vec<&str> = lowered
        .functions
        .iter()
        .map(|func| func.name.as_str())
        .collect();
    assert_eq!(names, ["step", "entry", "<entry>"]);
    assert_eq!(lowered.functions.len(), lowered.entry + 1);
    assert!(lowered.functions[lowered.entry].is_wrapper);
    for (index, func) in lowered.functions.iter().enumerate() {
        assert_eq!(func.vm_index, index);
        assert_eq!(func.is_wrapper, index == lowered.entry);
    }
}

const ARRAY_SOURCE: &str = r#"
fn lane(seed: u64) -> u64 {
    let mut lanes = [0u64; 4];
    for i in 0u64..4u64 {
        lanes[i] = seed + i;
    }
    let copy = lanes;
    return copy[3];
}
"#;

#[test]
fn array_lowering_is_deterministic() {
    let program = compile_ok(ARRAY_SOURCE);
    let first = lower_ok(&program, "lane");
    let second = lower_ok(&program, "lane");
    assert_eq!(first.bytes, second.bytes);
    assert_eq!(
        first.artifact.artifact_hash(),
        second.artifact.artifact_hash()
    );
    assert_eq!(first.source_map, second.source_map);
    for pos in &first.source_map {
        let func = &first.artifact.funcs()[pos.function];
        assert!(pos.pc >= func.entry_pc);
        assert!(pos.pc < first.artifact.region_end(pos.function));
    }
}

#[test]
fn array_bounds_trap_resolves_to_the_index_span() {
    let source = "fn f(a: u64) -> u8 { let xs = [1u8, 2u8]; return xs[a]; }";
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "f");
    let outcome = lowered
        .artifact
        .execute(lowered.entry, &[VmU256::from_u64(2)], &profile())
        .expect("host execution");
    match outcome {
        VmOutcome::Trap { pc, .. } => {
            let start = source.find("xs[a]").expect("the index expression");
            assert_eq!(
                lowered.span_at(pc),
                Some(Span::new(start, start + "xs[a]".len()))
            );
        }
        other => panic!("expected a bounds trap, got {other:?}"),
    }
}

/// At `vm-isa-2` a function's `assert` tags are its own ordinals, so its body
/// does not depend on the asserts lowered before it (R1 source e); at
/// `vm-isa-1` one artifact-wide counter numbers them.
#[test]
fn isa2_assert_tags_do_not_depend_on_other_functions() {
    let check = "fn check(a: u64) -> u64 { assert(a != 0u64); assert(a < 100u64); return a; }\n";
    let alone = format!("{check}fn entry(a: u64) -> u64 {{ return check(a); }}\n");
    let first = "fn first(a: u64) -> u64 { assert(a != 7u64); return a; }\n";
    let after = format!("{first}{check}fn entry(a: u64) -> u64 {{ return check(first(a)); }}\n");
    let body = |source: &str, gas_schedule_id| {
        let profile = Profile {
            gas_schedule_id,
            ..profile()
        };
        let lowered = lower_program(&compile_ok(source), "entry", &profile).expect("lowers");
        let i = lowered.function("check").unwrap().vm_index;
        let start = lowered.artifact.funcs()[i].entry_pc as usize;
        lowered.artifact.code()[start..lowered.artifact.region_end(i) as usize].to_vec()
    };
    assert_eq!(body(&alone, 2), body(&after, 2));
    assert_ne!(body(&alone, 1), body(&after, 1));
}
