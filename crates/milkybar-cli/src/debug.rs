mod cases;
mod open;
mod paths;
mod shape;
mod trace;

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Read as _, Write as _};
use std::path::Path;
use std::process::{self, Command};

use milkybar_core::codes;
use milkybar_core::drbg::parse_seed_arg;
use milkybar_core::runtime::{Fault, OsRng};
use milkybar_lang::{Diagnostic, preview};
use milkybar_proto::debug::path;
use milkybar_proto::plan::{Program, as_written};
use milkybar_vm::Profile;
use rand_core::RngCore;

use crate::confirm_vm::ConfirmVm;
use crate::diag::render_lang;
use crate::engine::Engine;
use crate::flags::{Args, usage};
use crate::options::{fail, faults};
use crate::root::{logical_root, module_text};
use crate::scan::{Found, Search, Subject as Scanned};
use crate::unified::{not_analysed, plain_check};
use crate::viewer::{self, Origin};

use cases::{Subject, changed};
use trace::Trace;

const ALLOW_SECRETS: &str = "--dangerously-allow-secrets";
const MAX_BYTES: usize = 32 << 20;
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

struct Options {
    seed: Option<[u8; 32]>,
    changes: Vec<Fault>,
    secrets: bool,
}

pub fn main(args: &Args) -> ! {
    let refuse = |message: &str| -> ! { usage("debug", message) };
    let source = args.operands[0].as_str();
    let out = args.value("--out");
    if source == "-" {
        refuse("`debug` needs a file, not standard input (use `./-` for a file named `-`)");
    }
    if out == Some("-") {
        refuse("--out needs a file, not standard output (use `./-` for a file named `-`)");
    }
    let allows_secrets = args.has(ALLOW_SECRETS);
    if allows_secrets && out.is_none() {
        refuse("`--dangerously-allow-secrets` needs --out; the page always shows every value");
    }
    let seed = args.value("--seed").map(|raw| {
        parse_seed_arg(raw)
            .unwrap_or_else(|_| refuse("--seed needs 0x plus 64 lowercase hex digits"))
    });
    let options = Options {
        seed,
        changes: faults(args),
        secrets: allows_secrets || out.is_none(),
    };
    let stop = |message: String| -> ! { fail(&message, 1) };
    let input = read(source).unwrap_or_else(|message| stop(message));
    let text = match input {
        Input::Protocol(text) => text,
        Input::Trace(trace) => {
            if let Some((flag, _)) = args.flags().next() {
                refuse(&format!(
                    "`{flag}` needs a protocol, and {source} is a recorded trace"
                ));
            }
            open::check(&trace)
                .map_err(|why| format!("cannot open {source}: {why}"))
                .and_then(|()| launch(trace.trim().as_bytes(), Origin::File))
                .unwrap_or_else(|message| stop(message));
            process::exit(0)
        }
    };
    let trace = record(Path::new(source), &text, &options).unwrap_or_else(|message| stop(message));
    if let Some(out) = out {
        export(out, trace.as_bytes(), allows_secrets).unwrap_or_else(|message| stop(message));
        println!("wrote {out}");
    } else {
        launch(trace.as_bytes(), Origin::Run).unwrap_or_else(|message| stop(message));
    }
    process::exit(0)
}

enum Input {
    Protocol(String),
    Trace(String),
}

/// Reads a protocol, or a trace of at most `MAX_BYTES`. What it starts with tells them apart.
fn read(path: &str) -> Result<Input, String> {
    let failed = |e: std::io::Error| format!("failed to read {path}: {e}");
    let mut file = File::open(path).map_err(failed)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    let is_trace = open::is_trace(&bytes);
    if !is_trace {
        file.read_to_end(&mut bytes).map_err(failed)?;
    } else if bytes.len() > MAX_BYTES {
        return Err(format!(
            "cannot open {path}: it is too large, and at most {MAX_BYTES} bytes are allowed"
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("failed to read {path}: stream did not contain valid UTF-8"))?;
    Ok(if is_trace {
        Input::Trace(text)
    } else {
        Input::Protocol(text)
    })
}

/// Runs the protocol `text` of `path` and the attacks that a scan finds, and returns the trace. Without
/// the secrets it holds no value but those that the untouched run sent. Diagnostics go to stderr.
fn record(path: &Path, text: &str, options: &Options) -> Result<String, String> {
    let shown = path.display();
    let failed = |why: &str| format!("cannot record {shown}: {why}");
    let root = logical_root(shown.to_string());
    let profile = Profile::default_profile();
    let loaded = preview::check_within(&root, profile.max_integer_bits(), |module| {
        module_text(&root, text, module)
    });
    let (program, findings) = plain_check(&root, loaded);
    let sources = (program.as_ref()).map_or_else(|sources| sources, Program::sources);
    for (_, finding) in &findings {
        finding.print(sources);
    }
    let has_errors = findings.iter().any(|(_, finding)| finding.is_error());
    let program = (program.ok().filter(|_| !has_errors))
        .ok_or_else(|| failed("it does not pass `milkybar check`"))?;

    let protocol = (program.checked().protocol.as_ref())
        .ok_or_else(|| failed("the root module has no protocol"))?;
    let direct = (program.direct()).map_err(|errors| {
        let messages: Vec<_> = errors.iter().map(|error| error.message.as_str()).collect();
        failed(&messages.join("; "))
    })?;
    let (Some(direct), Some(plan)) = (direct, program.plan()) else {
        let name = &protocol.name;
        return Err(failed(&format!(
            "the protocol `{name}` has handlers, and only one with steps can be recorded"
        )));
    };
    let artifacts = direct.lower(&profile).map_err(|errors| {
        for error in &errors {
            let at = error.source_span().unwrap_or(protocol.span);
            let error = Diagnostic::error(codes::NOT_LOWERED, error.kind.to_string(), at);
            eprint!("{}", render_lang(&error, program.sources()));
        }
        failed("it does not compile for the `default` profile")
    })?;
    let subject = Subject {
        plan,
        direct: &direct,
        artifacts: &artifacts,
        profile: profile.clone(),
        assertions: plan.assertions(),
        sites: (options.secrets).then(|| {
            let global = direct.session().global_verify;
            path::sites(plan, global.map(|verify| verify.symbol.as_str()))
        }),
    };
    let changes = ordered(&subject, &options.changes);
    subject.faults(&changes).map_err(|why| failed(&why))?;

    let seed = options.seed.unwrap_or_else(|| {
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut seed);
        seed
    });
    let compile = |profile: &Profile| program.for_replay(profile);
    let scanned = Scanned {
        path: &root,
        source: text,
        protocol: &plan.engine_input,
        errors: Vec::new(),
        unsupported: not_analysed(plan, program.sources()),
        as_written,
        compile: &compile,
    };
    let mut search = Search {
        vm: Some(ConfirmVm::new(profile)),
        budget: None,
        engine: Engine::Ast,
    };
    let search_options = search.options(scanned.protocol);
    let mut found = search
        .run(&scanned, &search_options, seed)
        .map_err(|errors| {
            let messages: Vec<_> = errors.iter().map(|error| error.message.as_str()).collect();
            failed(&format!("`scan` cannot read it: {}", messages.join("; ")))
        })?;
    let compiled = search.vm.as_ref().and_then(ConfirmVm::compiled);
    let (runs, cases) =
        cases::record(&subject, &found, compiled, seed, &changes).map_err(|why| failed(&why))?;
    if runs[0].setup.is_empty() && runs[0].sessions.iter().all(|s| s.entries.is_empty()) {
        return Err(failed("the protocol has nothing to run"));
    }
    found.rename(as_written);
    let Found {
        report, replays, ..
    } = &found;
    let goals = (report.results.iter().zip(replays))
        .map(|(result, replay)| (result, replay.as_ref().map(|(replay, _)| replay)))
        .collect();
    let trace = Trace::new(
        &subject,
        (protocol, program.sources()),
        (&runs, &cases),
        (goals, report.sessions),
        options.secrets,
    );
    let json = trace.json(MAX_BYTES).map_err(|why| failed(&why))?;
    if json.len() > MAX_BYTES {
        let len = json.len();
        return Err(failed(&format!(
            "the recording has {len} bytes, and at most {MAX_BYTES} are allowed"
        )));
    }
    Ok(json)
}

/// Each message that changes once, in the order in which they are sent. A dropped message cannot
/// be altered too.
fn ordered(subject: &Subject, changes: &[Fault]) -> Vec<Fault> {
    let names = subject.sent_names();
    let mut unique: Vec<Fault> = Vec::new();
    for change in changes {
        match unique
            .iter_mut()
            .find(|known| changed(known) == changed(change))
        {
            Some(known) if matches!(change, Fault::Drop(_)) => *known = change.clone(),
            Some(_) => {}
            None => unique.push(change.clone()),
        }
    }
    unique.sort_by_key(|change| names.iter().position(|name| *name == changed(change)));
    unique
}

/// Fails unless only the user can open `path`.
#[cfg(unix)]
fn is_private(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let found = fs::symlink_metadata(path)?.permissions().mode() & 0o7777;
    if found == mode {
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "{} has mode {found:o} and needs {mode:o}, since it holds secrets",
        path.display()
    )))
}

#[cfg(not(unix))]
fn is_private(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

/// Creates a file that only the user can open.
fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(FILE_MODE);
    }
    let file = options.open(path)?;
    if let Err(e) = is_private(path, FILE_MODE) {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(file)
}

fn launch(trace: &[u8], from: Origin) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("milkybar-{:016x}", OsRng.next_u64()));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(DIR_MODE);
    }
    builder
        .create(&dir)
        .map_err(|e| format!("cannot create debugger directory {}: {e}", dir.display()))?;
    let page = dir.join("debugger.html");
    if let Err(e) = write_page(&dir, &page, trace, from) {
        let _ = fs::remove_dir_all(&dir);
        return Err(format!("cannot write debugger page: {e}"));
    }
    println!("Debugger: {}", page.display());
    let mut browser = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(windows) {
        let mut cmd = Command::new("rundll32.exe");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    } else {
        Command::new("xdg-open")
    };
    let status = browser.arg(&page).status();
    match status {
        Ok(code) if code.success() => Ok(()),
        result => {
            let reason = match result {
                Ok(code) => code.to_string(),
                Err(e) => e.to_string(),
            };
            Err(format!(
                "could not open the browser ({reason}); open {} manually or use --out TRACE.json",
                page.display()
            ))
        }
    }
}

fn write_page(dir: &Path, page: &Path, trace: &[u8], from: Origin) -> std::io::Result<()> {
    is_private(dir, DIR_MODE)?;
    let mut html = BufWriter::new(create_private(page)?);
    viewer::write(&mut html, trace, from)?;
    html.flush()
}

fn export(out: &str, trace: &[u8], secrets: bool) -> Result<(), String> {
    let path = Path::new(out);
    let created = if secrets {
        create_private(path)
    } else {
        File::create_new(path)
    };
    let mut file = created.map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            format!("{out} already exists and stays unchanged; remove it or choose another --out")
        } else {
            format!("failed to create {out}: {e}")
        }
    })?;
    file.write_all(trace).map_err(|e| {
        let _ = fs::remove_file(out);
        format!("failed to write {out}: {e}")
    })?;
    if secrets {
        eprintln!(
            "warning: {out} holds the secrets of these runs: every secret and nonce, every value \
             that a role computed or received, what `scan` derived, and the source. Anyone with \
             the file has them."
        );
    } else {
        eprintln!(
            "note: {out} holds no values but those that the unchanged run sent, and neither the \
             seed nor the source; {ALLOW_SECRETS} adds the values and the source"
        );
    }
    Ok(())
}
