use std::collections::{HashSet, VecDeque};
use std::fmt::Display;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::{fs, io, process};

use milkybar_lang::preview::{self, Unformatted};
use milkybar_lang::{SourceMap, codes, module};

use crate::flags::{Args, usage};
use crate::root::{logical_root, read_input};
use crate::unified::project;

pub fn main(args: &Args) -> ! {
    if !args.has("--unified") {
        usage("fmt", "`fmt` is a preview command and needs --unified");
    }
    let check = args.has("--check");
    let succeeded = match args.value("--project") {
        Some(file) => format_project(args, file, check),
        None => format_files(&args.operands, check),
    };
    process::exit(i32::from(!succeeded))
}

fn error(message: impl Display) -> String {
    format!("error: {message}")
}

fn settled(result: Result<bool, String>) -> bool {
    result.unwrap_or_else(|message| {
        eprintln!("{message}");
        false
    })
}

fn format_files(paths: &[String], check: bool) -> bool {
    if paths.len() > 1 && paths.iter().any(|path| path == "-") {
        usage("fmt", "`-` cannot be used with other files");
    }
    let mut succeeded = true;
    for path in paths {
        let input = read_input(path, None).map_err(error);
        succeeded &=
            settled(input.and_then(|(display, text)| format(path, &display, &text, check)));
    }
    succeeded
}

fn format_project(args: &Args, file: &str, check: bool) -> bool {
    let targets = project::load(file).unwrap_or_else(|e| usage("fmt", &e));
    let selected = project::select("fmt", args, &targets).unwrap_or_else(|e| usage("fmt", &e));
    let home = Path::new(file).parent().unwrap_or(Path::new("")).join(".");
    let home = fs::canonicalize(home)
        .unwrap_or_else(|e| usage("fmt", &format!("failed to read {file}: {e}")));
    let mut pending: VecDeque<_> = (selected.iter())
        .map(|target| logical_root(target.root.clone()))
        .collect();
    let mut seen = HashSet::new();
    let mut succeeded = true;
    while let Some(path) = pending.pop_front() {
        let real = fs::canonicalize(&path);
        let leaves = (real.as_ref()).is_ok_and(|real| !real.starts_with(&home));
        if !seen.insert(real.unwrap_or_else(|_| PathBuf::from(&path))) {
            continue;
        }
        let input = if leaves {
            Err(error(format!(
                "{path} leads out of the project directory, so it stays unchanged"
            )))
        } else {
            read_input(&path, None).map_err(error)
        };
        succeeded &= settled(input.and_then(|(_, text)| {
            let imports = preview::imports(&text).into_iter().flatten();
            let modules = imports.filter_map(|import| module::canonical(&path, &import.path).ok());
            pending.extend(modules.filter(|module| belongs(file, module)));
            format(&path, &path, &text, check)
        }));
    }
    succeeded
}

fn belongs(project: &str, module: &str) -> bool {
    !module.starts_with("std/") && !module::relative(project, module).starts_with("../")
}

fn format(path: &str, display: &str, text: &str, check: bool) -> Result<bool, String> {
    let formatted = preview::format(text).map_err(|failure| match failure {
        Unformatted::Unparsed(errors) => {
            let mut sources = SourceMap::default();
            sources.add(logical_root(display.to_string()), text);
            for d in &errors {
                eprint!("{}", crate::diag::render_lang(d, &sources));
            }
            let unsupported = errors.iter().all(|d| d.code == codes::UNSUPPORTED);
            let status = if unsupported { "unsupported" } else { "failed" };
            format!("{display}: parse {status}")
        }
        Unformatted::Altered => error(format!(
            "internal: formatting {display} would change its tokens, so it stays unchanged"
        )),
    })?;
    let changed = formatted != text;
    if check {
        if changed {
            println!("{display}");
        }
        return Ok(!changed);
    }
    if path == "-" {
        let written = io::stdout().write_all(formatted.as_bytes());
        written.map_err(|e| error(format!("failed to write to standard output: {e}")))?;
    } else if changed {
        replace(path, &formatted).map_err(|e| {
            error(format!(
                "failed to write {path}, which stays unchanged: {e}"
            ))
        })?;
    }
    Ok(true)
}

fn replace(path: &str, text: &str) -> io::Result<()> {
    let target = fs::canonicalize(path)?;
    let permissions = fs::metadata(&target)?.permissions();
    if permissions.readonly() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the file is read-only",
        ));
    }
    fs::OpenOptions::new().write(true).open(&target)?;
    let staged = staged_path(&target);
    let mut file = fs::File::create_new(&staged)?;
    let replaced = file
        .write_all(text.as_bytes())
        .and_then(|()| file.set_permissions(permissions))
        .and_then(|()| fs::rename(&staged, &target));
    if replaced.is_err() {
        let _ = fs::remove_file(&staged);
    }
    replaced
}

fn staged_path(target: &Path) -> PathBuf {
    let name = target.file_name().unwrap_or_default().to_string_lossy();
    target.with_file_name(format!(".{name}.{}.tmp", process::id()))
}
