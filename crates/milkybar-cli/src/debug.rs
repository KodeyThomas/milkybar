use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::path::Path;
use std::process;

use crate::debug_trace;
use crate::flags::{Args, usage};
use crate::options::fail;

pub fn main(args: &Args) -> ! {
    let refuse = |message: &str| -> ! { usage("debug", message) };
    let source = args.operands[0].as_str();
    let out = args
        .value("--out")
        .unwrap_or_else(|| refuse("missing --out TRACE.json"));
    if source == "-" {
        refuse("`debug` needs a file, not standard input (use `./-` for a file named `-`)");
    }
    if out == "-" {
        refuse("--out needs a file, not standard output (use `./-` for a file named `-`)");
    }
    debug_trace::record(Path::new(source))
        .and_then(|trace| write_new(out, &trace))
        .unwrap_or_else(|message| fail(&message, 1));
    println!("wrote {out}");
    process::exit(0)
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
