use std::env;
use std::path::Path;
use std::process;

use milkybar_cert::check_certificate;
use milkybar_cert::json::{Value, to_canonical_string};

fn usage() -> ! {
    eprintln!(
        "usage: milkybar-cert check <certificate> --root <dir> [--expect-digest <hex>] [--json]"
    );
    process::exit(2);
}

fn plural(n: u128, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] != "check" {
        usage();
    }
    let mut cert: Option<String> = None;
    let mut root: Option<String> = None;
    let mut expect_digest: Option<String> = None;
    let mut json = false;
    let mut it = args[1..].iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => {
                let Some(value) = it.next() else { usage() };
                root = Some(value.clone());
            }
            "--expect-digest" => {
                let Some(value) = it.next() else { usage() };
                expect_digest = Some(value.clone());
            }
            "--json" => json = true,
            other if other.starts_with("--") => usage(),
            other => {
                if cert.is_some() {
                    usage();
                }
                cert = Some(other.to_string());
            }
        }
    }
    let Some(cert) = cert else { usage() };
    let Some(root) = root else { usage() };

    match check_certificate(Path::new(&cert), Path::new(&root), expect_digest.as_deref()) {
        Ok(accepted) => {
            if json {
                let value = Value::object([
                    ("accepted", Value::bool(true)),
                    (
                        "certificate_version",
                        Value::string(accepted.certificate_version),
                    ),
                    ("check_kind", Value::string(accepted.check_kind)),
                    ("goal_kind", Value::string(accepted.goal_kind)),
                    ("goal_summary", Value::string(accepted.goal_summary)),
                    ("source_path", Value::string(accepted.source_path)),
                    ("source_sha256", Value::string(accepted.source_sha256)),
                    ("model_id", Value::string(accepted.model_id)),
                    ("model_assurance", Value::string(accepted.model_assurance)),
                    ("sessions", Value::string(accepted.sessions.to_string())),
                    ("network", Value::string(accepted.network)),
                    ("slots", Value::string(accepted.slots.to_string())),
                    ("configs", Value::string(accepted.configs.to_string())),
                    ("exhaustive", Value::bool(accepted.exhaustive)),
                    ("digest", Value::string(accepted.digest)),
                ]);
                println!("{}", to_canonical_string(&value));
            } else {
                println!("accepted {}", accepted.certificate_version);
                println!("  check   {}", accepted.goal_summary);
                println!(
                    "  source  {} {}",
                    accepted.source_path, accepted.source_sha256
                );
                println!(
                    "  model   {} ({})",
                    accepted.model_id, accepted.model_assurance
                );
                println!(
                    "  scope   {}, {}, {}, {} ({})",
                    plural(accepted.sessions, "session", "sessions"),
                    accepted.network,
                    plural(accepted.slots, "slot", "slots"),
                    plural(accepted.configs, "configuration", "configurations"),
                    if accepted.exhaustive {
                        "exhaustive"
                    } else {
                        "non-exhaustive"
                    }
                );
                println!("  digest  {}", accepted.digest);
            }
            process::exit(0);
        }
        Err(err) => {
            if json {
                let value = Value::object([
                    ("accepted", Value::bool(false)),
                    ("code", Value::string(err.code.as_str())),
                    ("pointer", Value::string(err.pointer)),
                    ("message", Value::string(err.message)),
                ]);
                println!("{}", to_canonical_string(&value));
            } else {
                eprintln!("rejected {err}");
            }
            process::exit(1);
        }
    }
}
