use milkybar_core::group::Profile;
use milkybar_host::SplitMix64;
use milkybar_host::oracle::{self, RunOptions};

use super::replay::{Frontend, Root};

/// The protocol of `source`, if it is accepted, is over `group` and passes on the reference
/// runtime.
pub fn passing(frontend: Frontend, source: &str, group: Profile) -> Option<Root> {
    let root = frontend.read(source).ok()?;
    let protocol = root.protocol();
    if root.has_errors() || protocol.group_profile().ok() != Some(group) {
        return None;
    }
    let report = oracle::run(protocol, &RunOptions::default(), &mut SplitMix64(1));
    report
        .is_ok_and(|report| report.all_passed())
        .then_some(root)
}
