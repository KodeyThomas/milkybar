//! Each generated entry lowered to its own verified `vm-isa-1` artifact, and the VM as an
//! [`Executor`].

use std::collections::HashMap;

use milkybar_lang::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{EntryShape, Lowered, lower_program_with_shape};
use milkybar_vm::{Outcome, Profile};

use crate::Generated;
use crate::drive::{Executor, Stop};

/// The lowered artifacts of a generated protocol, in [`Generated`] order.
pub struct Artifacts {
    /// The program the artifacts were lowered from ([`Generated::program`]).
    pub source: String,
    /// Per role, per entry.
    pub entries: Vec<Vec<Lowered>>,
    pub global_verify: Option<Lowered>,
}

impl Artifacts {
    pub fn get(&self, symbol: &str) -> Option<&Lowered> {
        (self.entries.iter().flatten())
            .chain(&self.global_verify)
            .find(|l| l.manifest.symbol == symbol)
    }
}

/// Lower every entry (and the global `verify`) under `profile`, with the program-wide `bytes`
/// capacity the generated hashes need.
pub fn lower(g: &Generated, profile: &Profile) -> Result<Artifacts, String> {
    let source = g.program();
    let program = milkybar_lang::compile(&source)
        .map_err(|d| format!("generated source does not type-check: {}", d[0].message))?;
    let shape = EntryShape::new().with_bytes_capacity(g.bytes_capacity);
    let lower = |symbol: &str| {
        lower_program_with_shape(&program, symbol, profile, &shape).map_err(|errors| {
            let e = &errors[0];
            format!("{symbol}: {} (line {})", e.kind, e.span.line_col(&source).0)
        })
    };
    let entries = g
        .roles
        .iter()
        .map(|r| r.entries.iter().map(|e| lower(&e.symbol)).collect())
        .collect::<Result<_, _>>()?;
    let global_verify = g
        .global_verify
        .as_ref()
        .map(|v| lower(&v.symbol))
        .transpose()?;
    Ok(Artifacts {
        source,
        entries,
        global_verify,
    })
}

/// The reference VM as an [`Executor`]; records the gas of every call.
pub struct Vm<'a> {
    artifacts: HashMap<&'a str, &'a Lowered>,
    source: &'a str,
    profile: Profile,
    /// `(symbol, gas)` of every call, in order.
    pub gas: Vec<(String, u64)>,
}

impl<'a> Vm<'a> {
    pub fn new(artifacts: &'a Artifacts, profile: Profile) -> Vm<'a> {
        let all = artifacts
            .entries
            .iter()
            .flatten()
            .chain(&artifacts.global_verify);
        Vm {
            artifacts: all.map(|l| (l.manifest.symbol.as_str(), l)).collect(),
            source: &artifacts.source,
            profile,
            gas: Vec::new(),
        }
    }
}

impl Executor for Vm<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let fault = |m: String| Stop::Fault(format!("{symbol}: {m}"));
        let lowered = self
            .artifacts
            .get(symbol)
            .ok_or_else(|| fault("no artifact".into()))?;
        let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = lowered
            .manifest
            .encode_args(&values)
            .map_err(|e| fault(format!("{e:?}")))?;
        let outcome = lowered
            .artifact
            .execute(lowered.entry, &words, &self.profile)
            .map_err(|e| fault(format!("{e:?}")))?;
        self.gas.push((symbol.to_string(), outcome.gas_used()));
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { output, .. } => {
                match lowered.manifest.rejection_tag_from_output(&output) {
                    Some(tag) => Err(Stop::Reject(tag.span.line_col(self.source).0)),
                    None => Err(fault("REVERT without a rejection tag".into())),
                }
            }
            other => Err(fault(format!("{other:?}"))),
        }
    }
}
