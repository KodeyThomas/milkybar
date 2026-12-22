use milkybar_lang::value::Value;
use milkybar_lower::Lowered;
use milkybar_vm::{Outcome, Profile, TraceDigest};

/// The gas and the digest of the instructions and addresses of a run.
pub fn trace(lowered: &Lowered, args: &[Value], profile: &Profile) -> (u64, String) {
    let words = lowered.manifest.encode_args(args).unwrap();
    let mut digest = TraceDigest::new();
    let run = (lowered.artifact)
        .execute_observed(lowered.entry, &words, profile, &mut digest)
        .unwrap();
    let Outcome::Success { gas_used, .. } = run else {
        panic!("{run:?}");
    };
    (gas_used, format!("{:?}", digest.finish()))
}
