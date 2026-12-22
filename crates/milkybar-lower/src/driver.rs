use milkybar_lang::ir;
use milkybar_lang::span::Span;
use milkybar_lang::types::Type;
use milkybar_lang::value::Value;
use milkybar_lang::{
    InterpOptions, Outcome as InterpRawOutcome, TrapKind as InterpTrapKind, run_tests,
};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::{Outcome as VmOutcome, Profile};

use crate::{EntryShape, LowerError, Lowered, Lowerer, RejectTag, lower_resolved, source_trap};

pub const TEST_DRIVER_PREFIX: &str = "<test driver ";

#[derive(Clone, Debug)]
pub struct LoweredTestDriver {
    pub index: usize,
    pub name: String,
    pub span: Span,
    pub driver: Result<Lowered, Vec<LowerError>>,
}

fn driver_name(program: &ir::Program, index: usize) -> String {
    let base = format!("{TEST_DRIVER_PREFIX}{index}>");
    if program.funcs.iter().all(|f| f.name != base) {
        return base;
    }
    let mut n = 0usize;
    loop {
        let candidate = format!("{TEST_DRIVER_PREFIX}{index}#{n}>");
        if program.funcs.iter().all(|f| f.name != candidate) {
            return candidate;
        }
        n += 1;
    }
}

pub fn lower_test_drivers(program: &ir::Program, profile: &Profile) -> Vec<LoweredTestDriver> {
    Lowerer::new(program).test_drivers(profile)
}

impl Lowerer<'_> {
    pub fn test_drivers(&self, profile: &Profile) -> Vec<LoweredTestDriver> {
        if self.program.tests.is_empty() {
            return Vec::new();
        }
        let mut shared = ir::Program::clone(&self.program);
        std::mem::take(&mut shared.tests)
            .into_iter()
            .enumerate()
            .map(|(index, test)| {
                let name = driver_name(&self.program, index);
                shared.funcs.push(ir::FuncDef {
                    name: name.clone(),
                    args_at: None,
                    params: Vec::new(),
                    ret: Type::Unit,
                    labels: ir::Labels::default(),
                    contract: ir::Contract::default(),
                    body: test.body,
                    span: test.span,
                });
                let entry = [(name.as_str(), EntryShape::new())];
                let driver =
                    lower_resolved(&shared, self.prims(), &entry, profile).map(Lowered::from);
                shared.funcs.pop();
                LoweredTestDriver {
                    index,
                    name: test.name,
                    span: test.span,
                    driver,
                }
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InterpTestOutcome {
    Ok {
        fuel_used: u64,
        mem_used: u64,
    },
    Reject {
        span: Span,
        blame: Option<ir::Blame>,
        operator: Option<Span>,
        fuel_used: u64,
        mem_used: u64,
    },
    Trap {
        kind: InterpTrapKind,
        span: Span,
        operator: Option<Span>,
        fuel_used: u64,
        mem_used: u64,
    },
    OutOfGas {
        fuel_used: u64,
        mem_used: u64,
    },
}

impl InterpTestOutcome {
    fn summarize(outcome: &InterpRawOutcome) -> Self {
        match outcome {
            InterpRawOutcome::Ok {
                fuel_used,
                mem_used,
            } => Self::Ok {
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
            InterpRawOutcome::Reject {
                span,
                blame,
                operator,
                fuel_used,
                mem_used,
            } => Self::Reject {
                span: *span,
                blame: *blame,
                operator: *operator,
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
            InterpRawOutcome::Trap {
                kind,
                span,
                operator,
                fuel_used,
                mem_used,
            } => Self::Trap {
                kind: *kind,
                span: *span,
                operator: *operator,
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
            InterpRawOutcome::OutOfGas {
                fuel_used,
                mem_used,
            } => Self::OutOfGas {
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
        }
    }

    pub fn fuel_used(&self) -> u64 {
        match self {
            Self::Ok { fuel_used, .. }
            | Self::Reject { fuel_used, .. }
            | Self::Trap { fuel_used, .. }
            | Self::OutOfGas { fuel_used, .. } => *fuel_used,
        }
    }

    pub fn mem_used(&self) -> u64 {
        match self {
            Self::Ok { mem_used, .. }
            | Self::Reject { mem_used, .. }
            | Self::Trap { mem_used, .. }
            | Self::OutOfGas { mem_used, .. } => *mem_used,
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledTestOutcome {
    Return,
    Reject {
        tag: Option<RejectTag>,
        operator: Option<Span>,
        output: Vec<u8>,
    },
    Trap {
        kind: VmTrapKind,
        pc: u32,
        span: Option<Span>,
        operator: Option<Span>,
        exhaustion: bool,
    },
    OutOfGas,
    Malformed {
        detail: String,
    },
    LowerRejected {
        errors: Vec<LowerError>,
    },
    HostError {
        message: String,
    },
}

impl CompiledTestOutcome {
    pub fn is_return(&self) -> bool {
        matches!(self, Self::Return)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DifferentialVerdict {
    Agree,
    Disagree { detail: String },
}

#[derive(Clone, Debug)]
pub struct TestDifferentialRun {
    pub index: usize,
    pub name: String,
    pub span: Span,
    pub interpreter: Option<InterpTestOutcome>,
    pub compiled: CompiledTestOutcome,
    pub gas_used: u64,
    pub verdict: DifferentialVerdict,
}

impl TestDifferentialRun {
    pub fn agreed(&self) -> bool {
        matches!(self.verdict, DifferentialVerdict::Agree)
    }
}

#[derive(Clone, Debug)]
pub struct TestDifferentialReport {
    pub profile_record: String,
    pub interp_options: InterpOptions,
    pub tests: Vec<TestDifferentialRun>,
}

impl TestDifferentialReport {
    pub fn agree_count(&self) -> usize {
        self.tests.iter().filter(|t| t.agreed()).count()
    }

    pub fn disagree_count(&self) -> usize {
        self.tests.len() - self.agree_count()
    }

    pub fn passed_count(&self) -> usize {
        self.tests
            .iter()
            .filter(|t| {
                t.agreed()
                    && matches!(t.compiled, CompiledTestOutcome::Return)
                    && t.interpreter.as_ref().is_some_and(InterpTestOutcome::is_ok)
            })
            .count()
    }
}

fn run_driver(driver: &LoweredTestDriver, profile: &Profile) -> (CompiledTestOutcome, u64) {
    let lowered = match &driver.driver {
        Ok(lowered) => lowered,
        Err(errors) => {
            return (
                CompiledTestOutcome::LowerRejected {
                    errors: errors.clone(),
                },
                0,
            );
        }
    };
    match lowered.artifact.execute(lowered.entry, &[], profile) {
        Err(error) => (
            CompiledTestOutcome::HostError {
                message: error.to_string(),
            },
            0,
        ),
        Ok(outcome) => {
            let gas_used = outcome.gas_used();
            let compiled = match outcome {
                VmOutcome::Success { output, .. } => {
                    match lowered.manifest.decode_result(&output) {
                        Ok(Value::Unit) => CompiledTestOutcome::Return,
                        Ok(other) => CompiledTestOutcome::Malformed {
                            detail: format!("decoded {other:?}, expected unit"),
                        },
                        Err(error) => CompiledTestOutcome::Malformed {
                            detail: format!("result decode failed: {error}"),
                        },
                    }
                }
                VmOutcome::Revert { output, origin, .. } => CompiledTestOutcome::Reject {
                    tag: lowered
                        .manifest
                        .rejection_tag_from_output(origin, &output)
                        .cloned(),
                    operator: lowered.stopped_operator(&[], profile),
                    output,
                },
                VmOutcome::Trap { kind, pc, .. } => CompiledTestOutcome::Trap {
                    kind,
                    pc,
                    span: lowered.span_at(pc),
                    operator: lowered.stopped_operator(&[], profile),
                    exhaustion: kind.is_exhaustion(),
                },
                VmOutcome::OutOfGas { .. } => CompiledTestOutcome::OutOfGas,
            };
            (compiled, gas_used)
        }
    }
}

fn describe_compiled(outcome: &CompiledTestOutcome) -> String {
    match outcome {
        CompiledTestOutcome::Return => "RETURN".to_string(),
        CompiledTestOutcome::Reject { tag, output, .. } => match tag {
            Some(tag) => format!(
                "REVERT (tag {} at bytes {}..{})",
                tag.tag, tag.span.start, tag.span.end
            ),
            None => format!("REVERT ({} output bytes)", output.len()),
        },
        CompiledTestOutcome::Trap { kind, pc, span, .. } => match span {
            Some(span) => format!(
                "TRAP {kind} at pc {pc} (bytes {}..{})",
                span.start, span.end
            ),
            None => format!("TRAP {kind} at pc {pc}"),
        },
        CompiledTestOutcome::OutOfGas => "OutOfGas".to_string(),
        CompiledTestOutcome::Malformed { detail } => format!("malformed RETURN: {detail}"),
        CompiledTestOutcome::LowerRejected { errors } => {
            format!("lowering failed ({} error(s))", errors.len())
        }
        CompiledTestOutcome::HostError { message } => format!("host error: {message}"),
    }
}

fn describe_interp(outcome: &InterpTestOutcome) -> String {
    match outcome {
        InterpTestOutcome::Ok { .. } => "Ok".to_string(),
        InterpTestOutcome::Reject { span, .. } => {
            format!("Reject at bytes {}..{}", span.start, span.end)
        }
        InterpTestOutcome::Trap { kind, span, .. } => {
            format!("Trap {kind:?} at bytes {}..{}", span.start, span.end)
        }
        InterpTestOutcome::OutOfGas { .. } => "OutOfGas".to_string(),
    }
}

fn same_operator(interpreter: Option<Span>, compiled: Option<Span>) -> Result<(), String> {
    if interpreter == compiled {
        return Ok(());
    }
    Err(format!(
        "operators differ: interpreter {interpreter:?}, compiled {compiled:?}"
    ))
}

fn judge(
    interpreter: Option<&InterpTestOutcome>,
    compiled: &CompiledTestOutcome,
) -> DifferentialVerdict {
    let Some(interpreter) = interpreter else {
        return DifferentialVerdict::Disagree {
            detail: "interpreter produced no outcome for this test".to_string(),
        };
    };
    let agree = match (interpreter, compiled) {
        (InterpTestOutcome::Ok { .. }, CompiledTestOutcome::Return) => Ok(()),
        (
            InterpTestOutcome::Reject {
                span,
                blame,
                operator,
                ..
            },
            CompiledTestOutcome::Reject {
                tag: Some(tag),
                operator: compiled,
                ..
            },
        ) => {
            if tag.blame != *blame {
                Err(format!(
                    "blame differs: interpreter {blame:?}, compiled {:?}",
                    tag.blame
                ))
            } else if tag.span == *span {
                same_operator(*operator, *compiled)
            } else {
                Err(format!(
                    "reject sites differ: interpreter bytes {}..{}, compiled bytes {}..{}",
                    span.start, span.end, tag.span.start, tag.span.end
                ))
            }
        }
        (InterpTestOutcome::Reject { .. }, CompiledTestOutcome::Reject { tag: None, .. }) => {
            Err("compiled REVERT did not carry a resolvable rejection tag".to_string())
        }
        (
            InterpTestOutcome::Trap {
                kind,
                span,
                operator,
                ..
            },
            CompiledTestOutcome::Trap {
                kind: VmTrapKind::User(reason),
                span: Some(vm_span),
                operator: compiled,
                ..
            },
        ) if source_trap(*reason) == Some(*kind) => {
            if vm_span == span {
                same_operator(*operator, *compiled)
            } else {
                Err(format!(
                    "trap sites differ: interpreter bytes {}..{}, compiled bytes {}..{}",
                    span.start, span.end, vm_span.start, vm_span.end
                ))
            }
        }
        (
            InterpTestOutcome::Trap {
                kind: InterpTrapKind::MemoryLimit,
                ..
            },
            CompiledTestOutcome::Trap {
                kind: VmTrapKind::MemoryLimit,
                ..
            },
        ) => Ok(()),
        (
            InterpTestOutcome::Trap {
                kind: InterpTrapKind::CallDepth,
                ..
            },
            CompiledTestOutcome::Trap {
                kind: VmTrapKind::CallDepth,
                ..
            },
        ) => Ok(()),
        (InterpTestOutcome::OutOfGas { .. }, CompiledTestOutcome::OutOfGas) => Ok(()),
        _ => Err(format!(
            "interpreter {} vs compiled {}",
            describe_interp(interpreter),
            describe_compiled(compiled)
        )),
    };
    match agree {
        Ok(()) => DifferentialVerdict::Agree,
        Err(detail) => DifferentialVerdict::Disagree { detail },
    }
}

pub fn run_tests_differential(
    program: &ir::Program,
    profile: &Profile,
    interp_options: &InterpOptions,
) -> TestDifferentialReport {
    let interp_options = &InterpOptions {
        isa: milkybar_vm::Isa::V2.version(),
        ..*interp_options
    };
    let interpreted = run_tests(program, interp_options);
    let drivers = lower_test_drivers(program, profile);
    let tests = drivers
        .into_iter()
        .map(|driver| {
            let interpreter = interpreted
                .get(driver.index)
                .map(|outcome| InterpTestOutcome::summarize(&outcome.outcome));
            let (compiled, gas_used) = run_driver(&driver, profile);
            let verdict = judge(interpreter.as_ref(), &compiled);
            TestDifferentialRun {
                index: driver.index,
                name: driver.name,
                span: driver.span,
                interpreter,
                compiled,
                gas_used,
                verdict,
            }
        })
        .collect();
    TestDifferentialReport {
        profile_record: profile.record(),
        interp_options: *interp_options,
        tests,
    }
}
