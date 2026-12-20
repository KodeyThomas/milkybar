//! `milkybar lang audit <file.mb>... [--secret FN.PARAM]...` (WS14 M3): list every `declassify`
//! and every sink a secret reaches, in the format of `milkybar_lang::audit`.

use std::process;

use milkybar_lang::audit::Bundle;

pub fn audit_main(args: &crate::flags::Args) {
    let secrets: Vec<_> = args
        .flags()
        .map(|(_, v)| match v.and_then(|v| v.split_once('.')) {
            Some((func, param)) => (func.to_string(), param.to_string()),
            None => crate::flags::usage("lang audit", "`--secret` needs a value FN.PARAM"),
        })
        .collect();
    let files: Vec<_> = args.operands[1..]
        .iter()
        .map(|path| (path.as_str(), crate::read_source(path)))
        .collect();
    let bundle = Bundle::new(files.iter().map(|(p, s)| (*p, s.as_str())));
    match bundle.audit(&secrets) {
        Ok(report) => print!("{report}"),
        Err(diags) => {
            eprint!("{diags}");
            process::exit(1);
        }
    }
}
