//! Test-block lowering into zero-argument `vm-isa-1` drivers and the
//! differential against the reference interpreter.
//!
//! Each `test` block is lowered as its own zero-argument, unit-returning entry
//! behind the standard entry wrapper. The block's `assert`s become `REVERT`
//! rejection tags just as in an ordinary function, and a successful run
//! returns through the wrapper with empty output. Because every driver is a
//! separate artifact, one block's calls and locals cannot affect another.
//!
//! [`run_tests_differential`] runs the reference interpreter over the same
//! program and compares each block's outcome class: `Ok` against `RETURN`,
//! `Reject` against `REVERT` (with the rejection tag resolving to the same
//! assert span), `Trap` against the matching VM trap, and `OutOfGas` against
//! `OutOfGas`. A test block outside the lowering slice is reported as a
//! lowering error, never as agreement or as a pass. Gas and fuel are recorded
//! separately and never compared.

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
    EntryShape, LowerError, Lowered, RejectTag, TRAP_ARITHMETIC_OVERFLOW, TRAP_DIVISION_BY_ZERO,
    TRAP_INDEX_OUT_OF_BOUNDS, TRAP_SLICE_OUT_OF_BOUNDS, lower_program_with_shape,
};

/// Prefix for the synthetic zero-argument function emitted for a `test` block.
/// The `<` and `>` characters cannot occur in a source identifier, so the name
/// can never collide with a user function.
pub const TEST_DRIVER_PREFIX: &str = "<test driver ";

/// One lowered test block. `driver` is the verified artifact whose entry
/// wrapper takes no arguments and returns no values.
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

/// Lower every `test` block in source order as an independent zero-argument
/// driver. A block that uses a construct outside the supported slice yields
/// its lowering errors in [`LoweredTestDriver::driver`] without affecting the
/// other blocks.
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
                labels: ir::Labels::default(),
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

    pub fn fuel_used(&self) -> u64 {
        match self {
            InterpTestOutcome::Ok { fuel_used, .. }
            | InterpTestOutcome::Reject { fuel_used, .. }
            | InterpTestOutcome::Trap { fuel_used, .. }
            | InterpTestOutcome::OutOfGas { fuel_used, .. } => *fuel_used,
        }
    }

    pub fn mem_used(&self) -> u64 {
        match self {
            InterpTestOutcome::Ok { mem_used, .. }
            | InterpTestOutcome::Reject { mem_used, .. }
            | InterpTestOutcome::Trap { mem_used, .. }
            | InterpTestOutcome::OutOfGas { mem_used, .. } => *mem_used,
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, InterpTestOutcome::Ok { .. })
    }
}

/// Outcome of executing one compiled test driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledTestOutcome {
    /// `RETURN` with the unit output the driver's manifest expects.
    Return,
    /// `REVERT` with a rejection tag when the output resolves to one.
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
            InterpTestOutcome::Reject { span, .. },
            CompiledTestOutcome::Reject {
                tag: Some(tag),
                output,
            },
        ) => {
            let _ = output;
            if tag.span == *span {
                Ok(())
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
            InterpTestOutcome::Trap { kind, span, .. },
            CompiledTestOutcome::Trap {
                kind: VmTrapKind::User(reason),
                span: Some(vm_span),
                ..
            },
        ) if matches!(
            (kind, *reason),
            (InterpTrapKind::IndexOutOfBounds, TRAP_INDEX_OUT_OF_BOUNDS)
                | (InterpTrapKind::SliceOutOfBounds, TRAP_SLICE_OUT_OF_BOUNDS)
                | (InterpTrapKind::DivisionByZero, TRAP_DIVISION_BY_ZERO)
                | (InterpTrapKind::ArithmeticOverflow, TRAP_ARITHMETIC_OVERFLOW)
        ) =>
        {
            if vm_span == span {
                Ok(())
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

/// Run every `test` block through both the reference interpreter and the
/// lowered VM driver under `profile` (for lowering and execution) and
/// `interp_options` (for the interpreter), then compare outcome classes.
///
/// Fuel and gas are reported in separate fields and are never compared. The
/// interpreter's `target_isa()` is the profile's ISA, as in the lowering.
pub fn run_tests_differential(
    program: &ir::Program,
    profile: &Profile,
    interp_options: &InterpOptions,
) -> TestDifferentialReport {
    let interp_options = &InterpOptions {
        isa: crate::target_isa(profile).version(),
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
