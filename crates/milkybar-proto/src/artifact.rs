//! Each role lowered to one verified artifact for the profile's ISA holding all its entries, and
//! the VM as an [`Executor`].

use std::collections::HashMap;

use milkybar_lang::value::Value;
use milkybar_lang::{SourceMap, U256, module};
use milkybar_lower::{EntryShape, LoweredSet, Manifest, lower_entries};
use milkybar_vm::{Outcome, Profile};

use crate::Generated;
use crate::drive::{Executor, Stop};

/// The lowered artifacts of a generated protocol, in [`Generated`] order.
pub struct Artifacts {
    /// The program the artifacts were lowered from ([`Generated::program`]).
    pub source: String,
    /// The root and imported `lib/lang` modules behind [`Artifacts::source`].
    pub sources: SourceMap,
    /// Per role, one artifact whose `entries` follow [`crate::Role::entries`]; `None` for a role
    /// without entries.
    pub roles: Vec<Option<LoweredSet>>,
    pub global_verify: Option<LoweredSet>,
}

impl Artifacts {
    /// Every artifact: the roles' in order, then the global `verify`.
    pub fn all(&self) -> impl Iterator<Item = &LoweredSet> {
        self.roles.iter().flatten().chain(&self.global_verify)
    }

    /// The artifact holding entry `symbol`, and that entry's manifest.
    pub fn get(&self, symbol: &str) -> Option<(&LoweredSet, &Manifest)> {
        self.all()
            .find_map(|set| Some((set, set.entries.iter().find(|m| m.symbol == symbol)?)))
    }
}

/// A generated protocol's source and type-checked program, ready to inspect and lower without
/// recompiling.
pub struct Prepared<'a> {
    generated: &'a Generated,
    source: String,
    sources: SourceMap,
    program: milkybar_lang::ir::Program,
}

impl<'a> Prepared<'a> {
    /// The complete program source ([`Generated::program`]).
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The type-checked program compiled from [`Prepared::source`].
    pub fn program(&self) -> &milkybar_lang::ir::Program {
        &self.program
    }

    /// Lower each role's entries into one artifact (and the global `verify` into its own) under
    /// `profile`.
    pub fn lower(self, profile: &Profile) -> Result<Artifacts, String> {
        let shape = EntryShape::new();
        let lower = |symbols: Vec<&str>| {
            let entries: Vec<_> = symbols.iter().map(|&s| (s, shape.clone())).collect();
            lower_entries(&self.program, &entries, profile).map_err(|errors| {
                let e = &errors[0];
                let line = e.span.line_col(&self.source).0;
                format!("{}: {} (line {line})", symbols.join(", "), e.kind)
            })
        };
        let roles = self
            .generated
            .roles
            .iter()
            .map(|r| {
                let symbols: Vec<&str> = r.entries.iter().map(|e| e.symbol.as_str()).collect();
                (!symbols.is_empty()).then(|| lower(symbols)).transpose()
            })
            .collect::<Result<_, _>>()?;
        let global_verify = self
            .generated
            .global_verify
            .as_ref()
            .map(|v| lower(vec![&v.symbol]))
            .transpose()?;
        Ok(Artifacts {
            source: self.source,
            sources: self.sources,
            roles,
            global_verify,
        })
    }
}

/// Assemble and type-check `g`'s implementation-language program once so callers can inspect it
/// and lower it without recompiling.
pub fn prepare(g: &Generated) -> Result<Prepared<'_>, String> {
    let source = g.program();
    let loaded = milkybar_lang::compile_root(module::SOURCE, |p| match p {
        module::SOURCE => Some(source.clone()),
        _ => module::std_file(p),
    });
    let program = loaded
        .program
        .map_err(|d| format!("generated source does not type-check: {}", d[0].message))?;
    Ok(Prepared {
        generated: g,
        source,
        sources: loaded.sources,
        program,
    })
}

/// Lower each role's entries into one artifact (and the global `verify` into its own) under
/// `profile`.
pub fn lower(g: &Generated, profile: &Profile) -> Result<Artifacts, String> {
    prepare(g)?.lower(profile)
}

/// The reference VM as an [`Executor`]; records the gas of every call.
pub struct Vm<'a> {
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    source: &'a str,
    profile: Profile,
    /// `(symbol, gas)` of every call, in order.
    pub gas: Vec<(String, u64)>,
}

impl<'a> Vm<'a> {
    pub fn new(artifacts: &'a Artifacts, profile: Profile) -> Vm<'a> {
        let entries = artifacts
            .all()
            .flat_map(|set| {
                set.entries
                    .iter()
                    .map(move |m| (m.symbol.as_str(), (set, m)))
            })
            .collect();
        Vm {
            entries,
            source: &artifacts.source,
            profile,
            gas: Vec::new(),
        }
    }
}

impl Executor for Vm<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let fault = |m: String| Stop::Fault(format!("{symbol}: {m}"));
        let (set, manifest) = *self
            .entries
            .get(symbol)
            .ok_or_else(|| fault("no artifact".into()))?;
        let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest
            .encode_args(&values)
            .map_err(|e| fault(format!("{e:?}")))?;
        let outcome = set
            .artifact
            .execute(manifest.function_index, &words, &self.profile)
            .map_err(|e| fault(format!("{e:?}")))?;
        self.gas.push((symbol.to_string(), outcome.gas_used()));
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { output, origin, .. } => {
                match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Err(Stop::Reject(crate::program_line(self.source, tag.span))),
                    None => Err(fault("REVERT without a rejection tag".into())),
                }
            }
            other => Err(fault(format!("{other:?}"))),
        }
    }
}
