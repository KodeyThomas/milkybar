use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::path::Path;
use std::process::{self, Command};

use milkybar_core::runtime::OsRng;
use rand_core::RngCore;

use crate::debug_trace;
use crate::flags::{Args, usage};
use crate::options::fail;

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
    let trace = debug_trace::record(Path::new(source)).unwrap_or_else(|message| fail(&message, 1));
    if let Some(out) = out {
        write_new(out, &trace).unwrap_or_else(|message| fail(&message, 1));
        println!("wrote {out}");
    } else {
        launch(&trace).unwrap_or_else(|message| fail(&message, 1));
    }
    process::exit(0)
}

#[cfg(unix)]
fn for_the_owner_only() -> fs::DirBuilder {
    use std::os::unix::fs::DirBuilderExt;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
}

#[cfg(not(unix))]
fn for_the_owner_only() -> fs::DirBuilder {
    fs::DirBuilder::new()
}

fn launch(trace: &[u8]) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!("milkybar-{:016x}", OsRng.next_u64()));
    for_the_owner_only()
        .create(&dir)
        .map_err(|e| format!("cannot create debugger directory {}: {e}", dir.display()))?;
    let page = dir.join("debugger.html");
    if let Err(e) = write_viewer(&dir, &page, trace) {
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

fn write_viewer(dir: &Path, page: &Path, trace: &[u8]) -> std::io::Result<()> {
    macro_rules! asset {
        ($name:literal) => {
            fs::write(
                dir.join($name),
                include_bytes!(concat!("../../../gui/", $name)),
            )?
        };
    }
    asset!("GeistVariable.woff2");
    asset!("IoskeleyMonoTerm-Regular.woff2");
    asset!("IoskeleyMonoTerm-Medium.woff2");
    asset!("Geist-OFL.txt");
    asset!("IoskeleyMono-OFL.txt");
    let mut html = std::io::BufWriter::new(File::create_new(page)?);
    html.write_all(concat!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width, initial-scale=1\">",
        "<title>Milkybar debugger</title><style>",
        include_str!("../../../gui/gui.css"),
        "\n",
        include_str!("../../../gui/trace.css"),
        "</style><body><button class=\"btn\" id=\"replay\">Replay session</button>",
        "<script type=\"application/json\" id=\"trace\">",
    ).as_bytes())?;
    for chunk in trace.split_inclusive(|byte| *byte == b'<') {
        if let Some(prefix) = chunk.strip_suffix(b"<") {
            html.write_all(prefix)?;
            html.write_all(br"\u003c")?;
        } else {
            html.write_all(chunk)?;
        }
    }
    html.write_all(
        concat!(
            "</script><script>",
            include_str!("../../../gui/icons.js"),
            "\n",
            include_str!("../../../gui/light.js"),
            "\n",
            include_str!("../../../gui/trace.js"),
            "\n",
            include_str!("../../../gui/launch.js"),
            "\n</script>",
        )
        .as_bytes(),
    )?;
    html.flush()
}

fn write_new(out: &str, trace: &[u8]) -> Result<(), String> {
    let mut file = File::create_new(out).map_err(|e| {
        if e.kind() == ErrorKind::AlreadyExists {
            format!("{out} already exists and stays unchanged; remove it or choose another --out")
        } else {
            format!("failed to create {out}: {e}")
        }
    })?;
    file.write_all(trace).map_err(|e| {
        let _ = fs::remove_file(out);
        format!("failed to write {out}: {e}")
    })
}
