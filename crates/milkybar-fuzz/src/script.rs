//! A case as a replayable script: the role, the seed and pool session that fix every draw, and
//! each replaced delivery. `milkybar fuzz FILE --replay SCRIPT` runs it again.
//!
//! ```text
//! milkybar-fuzz-script 1
//! role Verifier
//! seed 0x2a
//! session 0
//! deliver respond.s 0xeed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010  # order+1
//! ```

use crate::{Case, Field, Fuzzer};

const MAGIC: &str = "milkybar-fuzz-script 1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    pub role: String,
    pub seed: u64,
    pub session: usize,
    /// `step.var`, the bytes delivered, and the mutation that made them.
    pub deliveries: Vec<(String, Vec<u8>, String)>,
}

impl Script {
    pub fn new(f: &Fuzzer, case: &Case) -> Script {
        Script {
            role: f.config.role.clone(),
            seed: f.config.seed,
            session: case.session,
            deliveries: case
                .fields
                .iter()
                .map(|d| (f.label(d.message), d.bytes.clone(), d.op.clone()))
                .collect(),
        }
    }

    /// The case on `f`'s protocol, which must be the script's role and seed.
    pub fn case(&self, f: &Fuzzer) -> Result<Case, String> {
        if (self.role.as_str(), self.seed) != (f.config.role.as_str(), f.config.seed) {
            return Err("the script was written for another role or seed".into());
        }
        let field = |(label, bytes, op): &(String, Vec<u8>, String)| {
            let message = f
                .targets
                .iter()
                .find(|&&m| f.label(m) == *label)
                .ok_or_else(|| format!("role {} receives no wire message {label}", self.role))?;
            Ok(Field {
                message: *message,
                op: op.clone(),
                bytes: bytes.clone(),
            })
        };
        Ok(Case {
            session: self.session,
            fields: self
                .deliveries
                .iter()
                .map(field)
                .collect::<Result<_, String>>()?,
        })
    }

    pub fn parse(text: &str) -> Result<Script, String> {
        let mut lines = text
            .lines()
            .map(|l| l.split_once('#').map_or((l, ""), |(code, op)| (code, op)))
            .map(|(code, op)| (code.trim(), op.trim()))
            .filter(|(code, _)| !code.is_empty());
        if lines.next().map(|l| l.0) != Some(MAGIC) {
            return Err(format!("a fuzz script starts with `{MAGIC}`"));
        }
        let mut field = |key: &str| {
            let (line, op) = lines.next().unwrap_or_default();
            let value = line.strip_prefix(key).filter(|v| v.starts_with(' '));
            (value.map(|v| (v.trim(), op)))
                .ok_or_else(|| format!("expected `{key} ...`, got `{line}`"))
        };
        let role = field("role")?.0.to_string();
        let seed = u64::from_str_radix(field("seed")?.0.trim_start_matches("0x"), 16)
            .map_err(|e| format!("seed: {e}"))?;
        let session = field("session")?
            .0
            .parse()
            .map_err(|e| format!("session: {e}"))?;
        let mut deliveries = Vec::new();
        while let Ok((d, op)) = field("deliver") {
            let (label, hex) = d.split_once(' ').ok_or("deliver needs `step.var 0xHEX`")?;
            deliveries.push((label.to_string(), unhex(hex.trim())?, op.to_string()));
        }
        Ok(Script {
            role,
            seed,
            session,
            deliveries,
        })
    }
}

impl std::fmt::Display for Script {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "{MAGIC}\nrole {}\nseed {:#x}\nsession {}",
            self.role, self.seed, self.session
        )?;
        for (label, bytes, op) in &self.deliveries {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            writeln!(f, "deliver {label} 0x{hex}  # {op}")?;
        }
        Ok(())
    }
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").ok_or("bytes are written 0xHEX")?;
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap_or("?"), 16))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("bad hex: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let s = Script {
            role: "Verifier".into(),
            seed: 42,
            session: 1,
            deliveries: vec![("respond.s".into(), vec![1, 0xff], "order+1".into())],
        };
        assert_eq!(Script::parse(&s.to_string()), Ok(s));
    }
}
