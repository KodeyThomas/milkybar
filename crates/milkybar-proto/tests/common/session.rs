use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, Span, TrapKind, U256};
use milkybar_lower::source_trap;
use milkybar_proto::artifact::{Artifacts, Vm};
use milkybar_proto::drive::{Abort, Invoke, Session, Stop, interpret};
use milkybar_proto::plan::{Direct, Program, Rejected, Site, compile};
use milkybar_proto::{AssertKind, slots_len};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::verifier::ISA_VERSION;
use milkybar_vm::{Outcome as VmOutcome, Profile};

pub type Script<'a> = &'a [(usize, &'a [u8])];

pub type Entry = (String, Vec<Vec<u8>>, Result<Vec<u8>, Site>);

#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Finished(Session<Site>),
    Trapped {
        symbol: String,
        kind: TrapKind,
        span: Span,
    },
    Stopped(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Run {
    pub entries: Vec<Entry>,
    pub drawn: usize,
    pub end: End,
}

impl Run {
    pub fn session(&self) -> &Session<Site> {
        match &self.end {
            End::Finished(session) => session,
            other => panic!("{other:?}"),
        }
    }

    pub fn sent(&self, message: usize) -> &[u8] {
        self.session().sent[message].as_deref().expect("sent")
    }
}

pub fn drive(
    direct: &Direct,
    script: Script,
    record: &[u8],
    mut exec: impl FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<Span>>,
    trap: impl Fn(&str, Vec<Value>) -> (TrapKind, Span),
) -> Run {
    let mut entries = Vec::new();
    let mut trapped = None;
    let mut drawn = 0;
    let finished = direct.run_with(
        |symbol, args| {
            let result = exec(symbol, args);
            let outcome = match &result {
                Ok(out) => Ok(out.clone()),
                Err(Stop::Reject(span)) => Err(direct.site(symbol, *span)),
                Err(Stop::Fault(_)) => {
                    let (kind, span) = trap(symbol, args.iter().map(|a| byte_array(a)).collect());
                    let symbol = symbol.to_string();
                    trapped = Some(End::Trapped { symbol, kind, span });
                    return result;
                }
            };
            let args = args.iter().map(|a| a.to_vec()).collect();
            entries.push((symbol.to_string(), args, outcome));
            result
        },
        &mut |draw| {
            let end = drawn + slots_len(direct.draws[draw].len);
            let slots = (record.get(drawn..end))
                .ok_or_else(|| format!("draw {draw} has too few recorded slots"))?;
            drawn = end;
            Ok(slots)
        },
        &mut |message, sent| {
            let changed = script.iter().find(|(m, _)| *m == message);
            Some(changed.map_or(sent, |(_, bytes)| bytes).to_vec())
        },
    );
    let end = match finished {
        Ok(session) => End::Finished(session),
        Err(reason) => trapped.unwrap_or(End::Stopped(reason)),
    };
    Run {
        entries,
        drawn,
        end,
    }
}

fn byte_array(bytes: &[u8]) -> Value {
    let byte = |&b: &u8| Value::Int(U256::from_u64(b.into()));
    Value::Array(bytes.iter().map(byte).collect())
}

fn vm_trap(artifacts: &Artifacts, profile: &Profile, symbol: &str, args: &[Value]) -> (u8, Span) {
    let (set, manifest) = artifacts.get(symbol).unwrap();
    let words = manifest.encode_args(args).unwrap();
    let outcome = (set.artifact)
        .execute(manifest.function_index, &words, profile)
        .unwrap();
    match outcome {
        VmOutcome::Trap {
            kind: VmTrapKind::User(reason),
            pc,
            ..
        } => (reason, set.span_at(pc).expect("a trap has a source site")),
        other => panic!("{symbol}: {other:?}"),
    }
}

pub fn on_both(program: &Program, script: Script) -> Run {
    let run = replayed(program, script, &[]);
    assert!(!matches!(run.end, End::Stopped(_)), "{run:?}");
    run
}

pub fn replayed(program: &Program, script: Script, record: &[u8]) -> Run {
    engines(&program.direct().unwrap().unwrap(), script, record)
}

pub fn engines(direct: &Direct, script: Script, record: &[u8]) -> Run {
    let options = InterpOptions {
        fuel: 1 << 32,
        mem_bytes: 1 << 30,
        isa: ISA_VERSION,
        ..InterpOptions::default()
    };
    let interpreted = drive(
        direct,
        script,
        record,
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        |symbol, args| match milkybar_lang::call_function(direct.program(), symbol, args, &options)
        {
            Err(CallFailure::Exit(Outcome::Trap { kind, span, .. })) => (kind, span),
            other => panic!("{symbol}: {other:?}"),
        },
    );
    for profile in [Profile::default_profile(), Profile::researcher(1 << 30)] {
        let artifacts = direct.lower(&profile).unwrap();
        let mut vm = Vm::new(&artifacts, profile.clone());
        let compiled = drive(
            direct,
            script,
            record,
            |symbol, args| vm.execute(symbol, args),
            |symbol, args| {
                let (reason, span) = vm_trap(&artifacts, &profile, symbol, &args);
                (source_trap(reason).expect("a source trap"), span)
            },
        );
        assert_eq!(compiled, interpreted, "{script:?}");
    }
    if let End::Finished(session) = &interpreted.end {
        agrees_on_malformed(direct, session);
    }
    interpreted
}

/// What the network delivers for a message of a session.
pub type Deliver<'a> = &'a dyn Fn(usize, usize, &[u8]) -> Vec<u8>;

/// Runs several sessions after one setup, on the interpreter and on the VM. Each draw takes the
/// next byte value.
pub fn sessions(program: &Program, count: usize, deliver: Deliver) -> Vec<Session<Site>> {
    let direct = program.direct().unwrap().unwrap();
    let run = |exec: &mut Invoke<Span>| {
        let mut drawn = 0u8;
        let mut draws = |draw: usize| {
            drawn += 1;
            Ok(vec![drawn; slots_len(direct.draws[draw].len)])
        };
        let mut network = |session, message, sent: &[u8]| Some(deliver(session, message, sent));
        (direct.run_sessions(count, exec, &mut draws, &mut network)).unwrap()
    };
    let options = InterpOptions {
        fuel: 1 << 32,
        mem_bytes: 1 << 30,
        isa: ISA_VERSION,
        ..InterpOptions::default()
    };
    let interpreted = run(&mut |symbol, args| interpret(direct.program(), &options, symbol, args));
    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let compiled = run(&mut |symbol, args| vm.execute(symbol, args));
    assert_eq!(compiled, interpreted);
    interpreted
}

pub fn agrees_on_malformed(direct: &Direct, session: &Session<Site>) {
    for (message, delivered) in session.delivered.iter().enumerate() {
        let Some(delivered) = delivered else { continue };
        let malformed = direct.malformed(message, delivered);
        let receiver = &direct.messages[message].to;
        let receiver = direct.roles.iter().position(|r| r.name == *receiver);
        let ended = &session.aborted[receiver.expect("a declared role")];
        let decode = AssertKind::Decode(message);
        match ended {
            Some(Abort::Rejected(site)) if site.kind == decode => {
                assert!(malformed.is_some(), "{message}: {delivered:?}");
            }
            Some(_) => {}
            None => assert_eq!(malformed, None, "{message}: {delivered:?}"),
        }
    }
}

pub fn load(source: &str) -> Result<Program, Rejected> {
    compile("typed.mb", |path| {
        (path == "typed.mb")
            .then(|| source.to_string())
            .or_else(|| milkybar_lang::module::std_file(path))
    })
}

pub fn program(source: &str) -> Program {
    load(source).unwrap_or_else(|r| panic!("{source}: {:?}", r.diagnostics))
}

pub fn text(source: &str, span: Span) -> &str {
    &source[span.start..span.end]
}

pub fn blocked_or_rejected(run: &Run, role: usize) -> Site {
    match &run.session().aborted[role] {
        Some(Abort::Rejected(site)) => *site,
        other => panic!("role {role}: {other:?}"),
    }
}
