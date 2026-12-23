use std::collections::HashMap;

use milkybar_lang::value::Value;
use milkybar_lang::{SourceMap, Span, U256, module};
use milkybar_lower::{EntryShape, LoweredSet, Lowerer, Manifest, RejectTag};
use milkybar_vm::{Outcome, Profile};

use crate::drive::{Executor, Rejection, Stop, byte_arrays};
use crate::events::Halt;
use crate::{Generated, Ty};

pub struct Artifacts {
    pub source: String,
    pub sources: SourceMap,
    pub roles: Vec<Option<LoweredSet>>,
    pub global_verify: Option<LoweredSet>,
    point_wire: Option<(LoweredSet, Profile)>,
}

impl Artifacts {
    pub(crate) fn direct(
        sources: SourceMap,
        roles: Vec<Option<LoweredSet>>,
        global_verify: Option<LoweredSet>,
    ) -> Self {
        Self {
            source: String::new(),
            sources,
            roles,
            global_verify,
            point_wire: None,
        }
    }

    /// These artifacts with the function that encodes a point held in a state.
    pub(crate) fn with_point_wire(self, encoder: LoweredSet, profile: Profile) -> Self {
        Self {
            point_wire: Some((encoder, profile)),
            ..self
        }
    }

    pub fn all(&self) -> impl Iterator<Item = &LoweredSet> {
        self.roles.iter().flatten().chain(&self.global_verify)
    }

    pub fn get(&self, symbol: &str) -> Option<(&LoweredSet, &Manifest)> {
        self.all()
            .find_map(|set| Some((set, set.entries.iter().find(|m| m.symbol == symbol)?)))
    }

    /// The line of a byte offset in the generated text, or in the sources of roles without one.
    pub fn place(&self, offset: usize) -> Option<String> {
        if !self.source.is_empty() {
            let line = crate::program_line(&self.source, Span::new(offset, offset));
            let line = Some(line).filter(|&line| line > 0);
            return line.map(|line| format!("generated line {line}"));
        }
        let (start, path, text) = self.sources.file(offset);
        let at = offset - start;
        let line = Span::new(at, at).line_col(text).0;
        Some(if start == 0 {
            format!("line {line}")
        } else {
            format!("line {line} in {path}")
        })
    }

    pub fn point_wire(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        let (set, profile) = self
            .point_wire
            .as_ref()
            .ok_or("no function encodes a point of this protocol")?;
        let manifest = &set.entries[0];
        let symbol = &manifest.symbol;
        let byte = |&b: &u8| Value::Int(U256::from_u64(u64::from(b)));
        let words = manifest
            .encode_args(&[Value::Array(raw.iter().map(byte).collect())])
            .map_err(|e| format!("{symbol} encode_args: {e:?}"))?;
        let outcome = set
            .artifact
            .execute(manifest.function_index, &words, profile)
            .map_err(|e| format!("{symbol} execute: {e:?}"))?;
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            other => Err(format!("{symbol}: {other:?}")),
        }
    }
}

pub struct Prepared<'a> {
    generated: &'a Generated,
    source: String,
    sources: SourceMap,
    program: milkybar_lang::ir::Program,
}

impl Prepared<'_> {
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn program(&self) -> &milkybar_lang::ir::Program {
        &self.program
    }

    pub fn lower(self, profile: &Profile) -> Result<Artifacts, String> {
        let shape = EntryShape::new();
        let lowerer = Lowerer::new(&self.program);
        let lower = |symbols: Vec<&str>| {
            let entries: Vec<_> = symbols.iter().map(|&s| (s, shape.clone())).collect();
            lowerer.entries(&entries, profile).map_err(|errors| {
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
        let has_point = self
            .generated
            .roles
            .iter()
            .any(|r| r.state.iter().any(|v| v.ty == Ty::Point))
            && self.program.function("mbp_point_wire").is_some();
        let point_wire = has_point
            .then(|| {
                let pw_profile = Profile::default_profile();
                lowerer
                    .entries(&[("mbp_point_wire", shape)], &pw_profile)
                    .map(|set| (set, pw_profile))
                    .map_err(|errors| {
                        let e = &errors[0];
                        let line = e.span.line_col(&self.source).0;
                        format!("mbp_point_wire: {} (line {line})", e.kind)
                    })
            })
            .transpose()?;
        Ok(Artifacts {
            source: self.source,
            sources: self.sources,
            roles,
            global_verify,
            point_wire,
        })
    }
}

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

pub fn lower(g: &Generated, profile: &Profile) -> Result<Artifacts, String> {
    prepare(g)?.lower(profile)
}

pub struct Vm<'a> {
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    profile: Profile,
    pub gas: Vec<(String, u64)>,
}

type Executed<'a> = (&'a LoweredSet, &'a Manifest, Outcome);

impl<'a> Vm<'a> {
    pub fn new(artifacts: &'a Artifacts, profile: Profile) -> Self {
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
            profile,
            gas: Vec::new(),
        }
    }
}

impl Executor for Vm<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        self.output(symbol, args)
            .map_err(|stop| stop.map(|tag| Rejection::Tag(tag.clone())))
    }
}

impl<'a> Vm<'a> {
    pub fn execute(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop<Span>> {
        self.output(symbol, args)
            .map_err(|stop| stop.map(|tag| tag.span))
    }

    fn output(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop<&'a RejectTag>> {
        let fault = |m: String| Stop::Fault(format!("{symbol}: {m}"));
        let (_, manifest, outcome) = self.outcome(symbol, args).map_err(fault)?;
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { output, origin, .. } => {
                match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Err(Stop::Reject(tag)),
                    None => Err(fault("REVERT without a rejection tag".into())),
                }
            }
            other => Err(fault(format!("{other:?}"))),
        }
    }

    /// As `execute`, and tells a trap from an exhausted resource.
    pub fn attempt(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Halt<Span>> {
        let fault = |m: String| Halt::Fault(format!("{symbol}: {m}"));
        let (set, manifest, outcome) = self.outcome(symbol, args).map_err(fault)?;
        let start = || {
            let entry = set.functions.iter().find(|f| f.name == symbol);
            entry.map_or_else(|| Span::new(0, 0), |f| f.span)
        };
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { output, origin, .. } => {
                Err(match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Halt::Rejected(tag.span),
                    None => fault("REVERT without a rejection tag".into()),
                })
            }
            Outcome::Trap { kind, pc, .. } => {
                let at = set.span_at(pc).unwrap_or_else(start);
                Err(if kind.is_exhaustion() {
                    Halt::Exhausted(at)
                } else {
                    Halt::Trapped(at)
                })
            }
            Outcome::OutOfGas { .. } => Err(Halt::Exhausted(start())),
        }
    }

    fn outcome(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Executed<'a>, String> {
        let (set, manifest) = *self.entries.get(symbol).ok_or("no artifact")?;
        let words = manifest
            .encode_args(&byte_arrays(args))
            .map_err(|e| format!("{e:?}"))?;
        let outcome = set
            .artifact
            .execute(manifest.function_index, &words, &self.profile)
            .map_err(|e| format!("{e:?}"))?;
        self.gas.push((symbol.to_string(), outcome.gas_used()));
        Ok((set, manifest, outcome))
    }
}
