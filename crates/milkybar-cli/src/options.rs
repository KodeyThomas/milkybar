use std::process;

use milkybar_core::runtime::Fault;
use milkybar_vm::Profile;

use crate::flags::{Args, usage};

pub(crate) fn fail(message: &str, code: i32) -> ! {
    eprintln!("error: {message}");
    process::exit(code);
}

pub(crate) fn named_profile(cmd: &str, args: &Args) -> Profile {
    let usage = |m: &str| -> ! { usage(cmd, m) };
    let gas = args.value("--gas").map(|raw| {
        raw.parse::<u64>()
            .unwrap_or_else(|_| usage(&format!("--gas needs a non-negative integer, got `{raw}`")))
    });
    let name = args.value("--profile").unwrap_or("default");
    let profile = match (name, gas) {
        ("default", None) => Profile::default_profile(),
        ("researcher", Some(gas)) => Profile::researcher(gas),
        ("researcher", None) => usage("`--profile researcher` needs --gas N"),
        ("default", Some(_)) => usage("`--profile default` takes no --gas"),
        (other, _) => usage(&format!("unknown profile '{other}'")),
    };
    profile
        .validate()
        .unwrap_or_else(|e| usage(&format!("invalid profile: {e}")));
    profile
}

pub(crate) fn faults(args: &Args) -> Vec<Fault> {
    args.flags()
        .filter_map(|(flag, var)| match flag {
            "--tamper" => Some(Fault::Tamper(var?.to_string())),
            "--drop" => Some(Fault::Drop(var?.to_string())),
            _ => None,
        })
        .collect()
}
