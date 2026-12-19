//! `--isa 1|2`, spelled and checked the same way by every command that lowers: `compile`, `lower`,
//! `vm-run`, `fuzz` and `attack --confirm-vm`. `vm-isa-N` runs on gas schedule N (the only pairs
//! the verifier accepts); `vm-isa-2` is the default.

use milkybar_vm::Profile;

/// The ISA a command lowers for without `--isa`.
pub const DEFAULT: u16 = 2;

/// The value of `--isa`; the error is the message every command prints, under its own usage.
pub fn parse(raw: Option<&str>) -> Result<u16, &'static str> {
    match raw {
        Some("1") => Ok(1),
        Some("2") => Ok(2),
        _ => Err("--isa needs 1 or 2"),
    }
}

/// `profile` on the gas schedule of `isa`.
pub fn apply(profile: Profile, isa: u16) -> Profile {
    Profile {
        gas_schedule_id: isa.into(),
        ..profile
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_1_and_2_parse() {
        assert_eq!(parse(Some("1")), Ok(1));
        assert_eq!(parse(Some("2")), Ok(2));
        for bad in [
            None,
            Some(""),
            Some("0"),
            Some("3"),
            Some("02"),
            Some("vm-isa-2"),
        ] {
            assert_eq!(parse(bad), Err("--isa needs 1 or 2"));
        }
    }

    #[test]
    fn the_isa_picks_the_gas_schedule() {
        for isa in [1, 2] {
            let p = apply(Profile::default_profile(), isa);
            assert_eq!(p.gas_schedule_id, u32::from(isa));
            p.validate().expect("a valid pair");
        }
    }
}
