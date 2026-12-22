use milkybar_lang::ir::Program;
use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, Span, TrapKind, call_function};
use milkybar_lower::{Lowered, source_trap};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::{Outcome as VmOutcome, Profile, TraceDigest};

const OPTIONS: InterpOptions = InterpOptions {
    fuel: 1_000_000_000,
    mem_bytes: 64 * 1024 * 1024,
    call_depth: 256,
    isa: 1,
};

pub type End = Result<Value, (TrapKind, Span)>;

fn on_vm(lowered: &Lowered, args: &[Value], profile: &Profile) -> End {
    let words = lowered.manifest.encode_args(args).unwrap();
    match lowered.artifact.execute(lowered.entry, &words, profile) {
        Ok(VmOutcome::Success { output, .. }) => {
            Ok(lowered.manifest.decode_result(&output).unwrap())
        }
        Ok(VmOutcome::Trap {
            kind: VmTrapKind::User(reason),
            pc,
            ..
        }) => Err((source_trap(reason).unwrap(), lowered.span_at(pc).unwrap())),
        other => panic!("{other:?}"),
    }
}

pub fn agree(program: &Program, lowered: &Lowered, args: &[Value], profile: &Profile) -> End {
    let entry = &lowered.manifest.symbol;
    let interpreted = match call_function(program, entry, args.to_vec(), &OPTIONS) {
        Ok(value) => Ok(value),
        Err(CallFailure::Exit(Outcome::Trap { kind, span, .. })) => Err((kind, span)),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        on_vm(lowered, args, profile),
        interpreted,
        "{entry} {args:?}"
    );
    interpreted
}

/// The gas and the digest of the instructions and addresses of a run.
pub fn trace(lowered: &Lowered, args: &[Value], profile: &Profile) -> (u64, String) {
    let words = lowered.manifest.encode_args(args).unwrap();
    let mut digest = TraceDigest::new();
    let run = (lowered.artifact)
        .execute_observed(lowered.entry, &words, profile, &mut digest)
        .unwrap();
    let VmOutcome::Success { gas_used, .. } = run else {
        panic!("{run:?}");
    };
    (gas_used, format!("{:?}", digest.finish()))
}
