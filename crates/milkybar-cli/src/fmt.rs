use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::{fs, io, process};

use milkybar_lang::SourceMap;
use milkybar_lang::codes;
use milkybar_lang::preview::{self, Unformatted};

use crate::flags::{Args, usage};
use crate::root::{logical_root, read_input};

pub fn main(args: &Args) -> ! {
    if !args.has("--unified") {
        usage("fmt", "`fmt` is a preview command and needs --unified");
    }
    let paths = &args.operands;
    if paths.len() > 1 && paths.iter().any(|path| path == "-") {
        usage("fmt", "`-` cannot be used with other files");
    }
    let check = args.has("--check");
    let mut succeeded = true;
    for path in paths {
        succeeded &= format(path, check).unwrap_or_else(|message| {
            eprintln!("{message}");
            false
        });
    }
    process::exit(i32::from(!succeeded))
}

fn format(path: &str, check: bool) -> Result<bool, String> {
    let error = |message: String| format!("error: {message}");
    let (display, text) = read_input(path, None).map_err(error)?;
    let formatted = preview::format(&text).map_err(|failure| match failure {
        Unformatted::Unparsed(errors) => {
            let mut sources = SourceMap::default();
            sources.add(logical_root(display.clone()), text.as_str());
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
