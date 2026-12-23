use std::fs;
use std::process;

use milkybar_core::ast::Protocol;
use milkybar_fuzz::script::Script;
use milkybar_fuzz::{Config, Fuzzer};
use milkybar_proto::Generated;
use milkybar_proto::artifact::Artifacts;
use milkybar_vm::Profile;

use crate::style::{ALERT, BOLD, CYAN, DIM, GREEN, RED, Style};
use crate::vm_run::{CheckPolicy, fail, load_protocol, named_profile};

pub(crate) const ERROR: i32 = 1;
const FINDINGS: i32 = 2;
pub(crate) const CANNOT_FUZZ: i32 = 3;

fn usage(message: &str) -> ! {
    crate::flags::usage("fuzz", message)
}

pub fn fuzz_main(args: &crate::flags::Args) {
    let path = &args.operands[0];
    let role = args.value("--role").map(str::to_string);
    let replay = args.value("--replay");
    let unchecked = args.has("--unchecked");
    let profile = named_profile("fuzz", args.value("--profile"), args.value("--gas"), None);
    let seed = args.value("--seed").map(|value| {
        u64::from_str_radix(value.trim_start_matches("0x"), 16)
            .unwrap_or_else(|_| usage(&format!("bad --seed `{value}`")))
    });
    let iterations = args.value("--iterations").map_or(500, |value| {
        value
            .parse::<u64>()
            .unwrap_or_else(|_| usage(&format!("bad --iterations `{value}`"))) as usize
    });
    if replay.is_some() && role.is_some() {
        usage("--replay takes its role from the script");
    }
    if replay.is_none() && role.is_none() {
        usage("--role is required");
    }
    let script = replay.map(|p| {
        let text = fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("{p}: {e}"), ERROR));
        Script::parse(&text).unwrap_or_else(|e| fail(&e, ERROR))
    });
    let (role, seed) = match (&script, role) {
        (Some(s), None) => (s.role.clone(), s.seed),
        (None, Some(role)) => (role, seed.unwrap_or(0)),
        _ => unreachable!("checked --role / --replay conflict above"),
    };
    let request = Request {
        role,
        seed,
        script,
        iterations,
        profile,
    };
    if args.has("--unified") {
        return crate::unified::fuzz(path, unchecked, request);
    }
    let check = if unchecked {
        CheckPolicy::Skip
    } else {
        CheckPolicy::ErrorsOnly
    };
    let (source, proto) = load_protocol(path, check);
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| {
        eprint!("{}", crate::diag::render(&d, path, &source));
        process::exit(ERROR);
    });
    let artifacts = milkybar_proto::artifact::lower(&g, &request.profile)
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), CANNOT_FUZZ));
    request.fulfil(&proto, &g, &artifacts, |_| {});
}

pub(crate) struct Request {
    role: String,
    seed: u64,
    script: Option<Script>,
    iterations: usize,
    pub profile: Profile,
}

impl Request {
    pub fn role(&self) -> &str {
        &self.role
    }

    /// Fuzzes the lowered roles of `proto`, whose names `as_written` gives the spelling of the
    /// source.
    pub fn fulfil(
        self,
        proto: &Protocol,
        g: &Generated,
        artifacts: &Artifacts,
        as_written: fn(&mut String),
    ) {
        let Self {
            role,
            seed,
            script,
            iterations,
            profile,
        } = self;
        let is_role = |name: &String| {
            let mut name = name.clone();
            as_written(&mut name);
            name == role
        };
        if !g.roles.iter().any(|r| is_role(&r.name)) {
            usage(&format!("no role `{role}` in {}", g.protocol));
        }
        let config = Config {
            as_written,
            ..Config::new(&role, seed)
        };
        let f = Fuzzer::new(proto, g, artifacts, profile, config)
            .unwrap_or_else(|e| fail(&format!("cannot fuzz: {e}"), CANNOT_FUZZ));
        if let Some(script) = script {
            let case = script.case(&f).unwrap_or_else(|e| fail(&e, ERROR));
            let t = f.trial(&case);
            let says = |a: bool| if a { "accepts" } else { "rejects" };
            println!("replay: role {role} {} on the VM", says(t.accepted));
            println!(
                "  reference runtime: {}",
                t.reference.map_or("no verdict", |a| says(a))
            );
            if let Some((check, gas)) = t.rejection {
                println!("  verify rejects at {} with {gas} gas", f.place(check));
            }
            match t.verdict {
                Some(v) => {
                    println!("  {}: {}", v.class.name(), v.summary);
                    process::exit(FINDINGS);
                }
                None => println!("  no finding"),
            }
            return;
        }
        let targets: Vec<String> = f
            .targets
            .iter()
            .map(|&m| format!("{} ({})", f.label(m), g.messages[m].ty.name()))
            .collect();
        if !crate::tty::stdout_is_tty() {
            println!(
                "fuzz {} role {role} seed {seed:#x}: {}",
                g.protocol,
                targets.join(", ")
            );
            let report = f.fuzz(iterations);
            println!(
                "  {} cases, {} accepted, {} finding(s)",
                report.cases,
                report.accepted,
                report.findings.len()
            );
            for (i, finding) in report.findings.iter().enumerate() {
                println!(
                    "finding {}: {}: {}",
                    i + 1,
                    finding.class.name(),
                    finding.summary
                );
                for case in &finding.cases {
                    for line in Script::new(&f, case).to_string().lines() {
                        println!("    {line}");
                    }
                }
            }
            if !report.findings.is_empty() {
                process::exit(FINDINGS);
            }
            return;
        }
        let st = Style::detect();
        let pair =
            |key: &str, value: &str| println!("  {}{value}", st.paint(CYAN, &format!("{key:<10}")));
        println!("{} {}", st.paint(DIM, "fuzz"), st.paint(BOLD, &g.protocol));
        pair("role", &role);
        pair("seed", &format!("{seed:#x}"));
        pair("targets", &targets.join(", "));
        let started = std::time::Instant::now();
        let report = {
            let _progress = crate::tty::Progress::start(format!("fuzzing {iterations} case(s)"));
            f.fuzz(iterations)
        };
        for (i, finding) in report.findings.iter().enumerate() {
            println!(
                "\n  {} {}  {}",
                st.paint(ALERT, &format!("finding {}", i + 1)),
                st.paint(BOLD, finding.class.name()),
                finding.summary
            );
            for case in &finding.cases {
                for line in Script::new(&f, case).to_string().lines() {
                    println!("      {}", st.paint(DIM, line));
                }
            }
        }
        let parts = [
            (report.cases, "cases", ""),
            (report.accepted, "accepted", ""),
            (report.findings.len(), "finding(s)", RED),
        ];
        let tally = crate::tty::tally(&parts, started.elapsed());
        let mark = match (report.findings.is_empty(), st.unicode) {
            (true, true) => st.paint(GREEN, "✓"),
            (true, false) => st.paint(GREEN, "ok"),
            (false, true) => st.paint(ALERT, "✗"),
            (false, false) => st.paint(ALERT, "FAIL"),
        };
        println!("\n  {mark}{}", &tally[1..]);
        if !report.findings.is_empty() {
            process::exit(FINDINGS);
        }
    }
}
