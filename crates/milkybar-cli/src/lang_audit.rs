//! `milkybar lang audit <file.mb>... [--secret FN.PARAM]...` (WS14 M3): list every `declassify`
//! and every sink a secret reaches, in the format of `milkybar_lang::audit`.

use std::process;

use milkybar_lang::audit::Bundle;

pub fn audit_main(args: &[String]) {
    let fail = |msg: &str| -> ! {
        eprintln!("error: {msg}");
        process::exit(2);
    };
    let mut files = Vec::new();
    let mut secrets = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--secret" => {
                let Some((func, param)) = rest.next().and_then(|v| v.split_once('.')) else {
                    fail("`--secret` needs a value FN.PARAM")
                };
                secrets.push((func.to_string(), param.to_string()));
            }
            flag if flag.starts_with("--") => fail(&format!(
                "unknown `lang audit` option '{flag}' (expected --secret)"
            )),
            path => files.push((path, crate::read_source(path))),
        }
    }
    if files.is_empty() {
        fail("usage: milkybar lang audit <file.mb>... [--secret FN.PARAM]...");
    }
    let bundle = Bundle::new(files.iter().map(|(p, s)| (*p, s.as_str())));
    match bundle.audit(&secrets) {
        Ok(report) => print!("{report}"),
        Err(diags) => {
            eprint!("{diags}");
            process::exit(1);
        }
    }
}
