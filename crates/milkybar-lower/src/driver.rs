//! `test` blocks lowered to zero-argument drivers, and the differential that
//! compares each driver's outcome class with the interpreter's. Gas and fuel
//! are recorded but never compared.

use milkybar_lang::ir;
use milkybar_lang::span::Span;
use milkybar_lang::types::Type;
use milkybar_lang::value::Value;
use milkybar_lang::{
    InterpOptions, Outcome as InterpRawOutcome, TrapKind as InterpTrapKind, run_tests,
};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::{Outcome as VmOutcome, Profile};

use crate::{
    EntryShape, LowerError, Lowered, RejectTag, TRAP_INDEX_OUT_OF_BOUNDS, lower_program_with_shape,
};

/// Prefix of a driver's function name; `<` cannot start a source identifier.
pub const TEST_DRIVER_PREFIX: &str = "<test driver ";

/// One lowered test block.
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

/// Lowers each `test` block, in source order, as its own artifact.
pub fn lower_test_drivers(program: &ir::Program, profile: &Profile) -> Vec<LoweredTestDriver> {
    program
        .tests
        .iter()
        .enumerate()
        .map(|(index, test)| {
            let name = driver_name(program, index);
            let mut augmented = program.clone();
            augmented.funcs.push(ir::FuncDef {
                name: name.clone(),
                params: Vec::new(),
                ret: Type::Unit,
                body: test.body.clone(),
                span: test.span,
            });
            let driver = lower_program_with_shape(&augmented, &name, profile, &EntryShape::new());
            LoweredTestDriver {
                index,
                name: test.name.clone(),
                span: test.span,
                driver,
            }
        })
        .collect()
}

/// Summary of one interpreter `test` outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InterpTestOutcome {
    Ok {
        fuel_used: u64,
        mem_used: u64,
    },
    Reject {
        span: Span,
        fuel_used: u64,
        mem_used: u64,
    },
    Trap {
        kind: InterpTrapKind,
        span: Span,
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
            } => InterpTestOutcome::Ok {
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
            InterpRawOutcome::Reject {
                span,
                fuel_used,
                mem_used,
            } => InterpTestOutcome::Reject {
                span: *span,
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
            InterpRawOutcome::Trap {
                kind,
                span,
                fuel_used,
                mem_used,
            } => InterpTestOutcome::Trap {
                kind: *kind,
                span: *span,
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
            InterpRawOutcome::OutOfGas {
                fuel_used,
                mem_used,
            } => InterpTestOutcome::OutOfGas {
                fuel_used: *fuel_used,
                mem_used: *mem_used,
            },
        }
    }

    fn usage(&self) -> (u64, u64) {
        match self {
            InterpTestOutcome::Ok {
                fuel_used,
                mem_used,
            }
            | InterpTestOutcome::Reject {
                fuel_used,
                mem_used,
                ..
            }
            | InterpTestOutcome::Trap {
                fuel_used,
                mem_used,
                ..
            }
            | InterpTestOutcome::OutOfGas {
                fuel_used,
                mem_used,
            } => (*fuel_used, *mem_used),
        }
    }

    pub fn fuel_used(&self) -> u64 {
        self.usage().0
    }

    pub fn mem_used(&self) -> u64 {
        self.usage().1
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, InterpTestOutcome::Ok { .. })
    }
}

/// Outcome of executing one compiled test driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledTestOutcome {
    Return,
    Reject {
        tag: Option<RejectTag>,
        output: Vec<u8>,
    },
    Trap {
        kind: VmTrapKind,
        pc: u32,
        span: Option<Span>,
        exhaustion: bool,
    },
    OutOfGas,
    /// The driver returned bytes the manifest could not decode as unit.
    Malformed {
        detail: String,
    },
    /// The test block uses constructs outside the lowering slice.
    LowerRejected {
        errors: Vec<LowerError>,
    },
    /// The VM host refused to execute the artifact under the profile.
    HostError {
        message: String,
    },
}

impl CompiledTestOutcome {
    pub fn is_return(&self) -> bool {
        matches!(self, CompiledTestOutcome::Return)
    }
}

/// Whether one test block's interpreter and compiled outcomes agree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DifferentialVerdict {
    Agree,
    Disagree { detail: String },
}

/// Differential record for one test block.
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

/// Differential record for a whole program's `test` blocks.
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
                    && t.compiled.is_return()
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
                VmOutcome::Revert { output, .. } => CompiledTestOutcome::Reject {
                    tag: lowered.manifest.rejection_tag_from_output(&output).cloned(),
                    output,
                },
                VmOutcome::Trap { kind, pc, .. } => CompiledTestOutcome::Trap {
                    kind,
                    pc,
                    span: lowered.span_at(pc),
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
        CompiledTestOutcome::Reject { tag, output } => match tag {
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

fn same_site(what: &str, interp: Span, compiled: Span) -> Result<(), String> {
    if interp == compiled {
        Ok(())
    } else {
        Err(format!(
            "{what} sites differ: interpreter bytes {}..{}, compiled bytes {}..{}",
            interp.start, interp.end, compiled.start, compiled.end
        ))
    }
}

fn judge(
    interpreter: Option<&InterpTestOutcome>,
    compiled: &CompiledTestOutcome,
) -> DifferentialVerdict {
    use CompiledTestOutcome as C;
    use InterpTestOutcome as I;
    let Some(interpreter) = interpreter else {
        return DifferentialVerdict::Disagree {
            detail: "interpreter produced no outcome for this test".to_string(),
        };
    };
    let agree = match (interpreter, compiled) {
        (I::Ok { .. }, C::Return) | (I::OutOfGas { .. }, C::OutOfGas) => Ok(()),
        (I::Reject { span, .. }, C::Reject { tag: Some(tag), .. }) => {
            same_site("reject", *span, tag.span)
        }
        (I::Reject { .. }, C::Reject { tag: None, .. }) => {
            Err("compiled REVERT did not carry a resolvable rejection tag".to_string())
        }
        (
            I::Trap { kind, span, .. },
            C::Trap {
                kind: vm_kind,
                span: vm_span,
                ..
            },
        ) => match (kind, vm_kind, vm_span) {
            (
                InterpTrapKind::IndexOutOfBounds,
                VmTrapKind::User(TRAP_INDEX_OUT_OF_BOUNDS),
                Some(vm_span),
            ) => same_site("trap", *span, *vm_span),
            (InterpTrapKind::MemoryLimit, VmTrapKind::MemoryLimit, _)
            | (InterpTrapKind::CallDepth, VmTrapKind::CallDepth, _) => Ok(()),
            _ => Err(mismatch(interpreter, compiled)),
        },
        _ => Err(mismatch(interpreter, compiled)),
    };
    match agree {
        Ok(()) => DifferentialVerdict::Agree,
        Err(detail) => DifferentialVerdict::Disagree { detail },
    }
}

fn mismatch(interpreter: &InterpTestOutcome, compiled: &CompiledTestOutcome) -> String {
    format!(
        "interpreter {} vs compiled {}",
        describe_interp(interpreter),
        describe_compiled(compiled)
    )
}

/// Runs every `test` block through the interpreter and its compiled driver
/// and compares outcome classes.
pub fn run_tests_differential(
    program: &ir::Program,
    profile: &Profile,
    interp_options: &InterpOptions,
) -> TestDifferentialReport {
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
