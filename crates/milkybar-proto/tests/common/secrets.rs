use std::collections::BTreeSet;
use std::path::Path;

use milkybar_lang::{codes, secrecy};

use super::session::{load, text};

const HEADER: &str = "| Function | Result | Errors | Accepts a secret as |";

pub const MATHEMATICS: [&str; 8] = [
    "algebra",
    "rational",
    "residue",
    "linear",
    "polynomial",
    "quotient",
    "binary",
    "curve",
];

const FLAGS: [(&str, &str); 3] = [
    ("aead::Opened<4>", "aead::opened::<4>"),
    ("exchange::Agreement", "exchange::agreed"),
    ("kem::Agreement", "kem::agreed"),
];

#[derive(Clone, Copy)]
pub struct Case {
    pub row: &'static str,
    pub parameters: &'static str,
    pub result: &'static str,
    pub call: &'static str,
}

pub const fn case(
    row: &'static str,
    parameters: &'static str,
    result: &'static str,
    call: &'static str,
) -> Case {
    Case {
        row,
        parameters,
        result,
        call,
    }
}

pub fn sinks(head: &str, case: &Case, secret: &[&str], label: &str) -> Vec<(&'static str, String)> {
    let mut parameters = case.parameters.to_string();
    for name in secret {
        parameters = parameters.replace(&format!("{name}: "), &format!("{name}: secret "));
    }
    let source = format!(
        "{head}fn f({parameters}) {{ let r: {label} {} = {}; }}",
        case.result, case.call
    );
    let program = load(&source).unwrap_or_else(|errors| panic!("{}: {errors:?}", case.call));
    (secrecy::check(&program.checked().program).iter())
        .map(|found| (found.code, text(&source, found.span).to_string()))
        .collect()
}

fn names(case: &Case) -> Vec<&'static str> {
    (case.parameters.split(", "))
        .filter_map(|parameter| parameter.split_once(": "))
        .map(|(name, _)| name)
        .collect()
}

pub fn accepted(head: &str, case: &Case) -> Vec<&'static str> {
    let refusals = [codes::SECRET_IN_CALLEE, codes::SECRET_BYTES_EQ];
    let mut accepted = names(case);
    accepted.retain(|name| {
        let found = sinks(head, case, &[name], "secret");
        assert!(
            (found.iter()).all(|(code, at)| refusals.contains(code) && at == case.call),
            "{}: {found:?}",
            case.call
        );
        found.is_empty()
    });
    if !accepted.is_empty() {
        assert_eq!(sinks(head, case, &accepted, "secret"), [], "{}", case.call);
    }
    accepted
}

pub fn rows(module: &str) -> Vec<(String, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../lib/lang/api")
        .join(module)
        .with_extension("md");
    let entries =
        std::fs::read_to_string(&path).unwrap_or_else(|why| panic!("{}: {why}", path.display()));
    let (_, table) = entries.split_once(HEADER).expect("a table of functions");
    (table.lines().skip(2))
        .map_while(|line| line.strip_prefix("| ")?.strip_suffix(" |"))
        .map(|row| {
            let cells: Vec<_> = row.split(" | ").collect();
            let [function, _, _, secrets] = cells[..] else {
                panic!("{row}");
            };
            (function.to_string(), secrets.to_string())
        })
        .collect()
}

fn has_no_parameter(row: &str) -> bool {
    row.split("`, `")
        .all(|call| call.trim_end_matches('`').ends_with("()"))
}

fn secrets(head: &str, case: &Case) -> String {
    let accepted = accepted(head, case);
    let names = if accepted.is_empty() {
        "—".to_string()
    } else {
        format!("`{}`", accepted.join("`, `"))
    };
    let is_secret = |arguments: &[&str]| {
        let found = sinks(head, case, arguments, "public");
        let kept = (codes::SECRET_TO_PUBLIC, case.call.to_string());
        assert!(found.iter().all(|sink| *sink == kept), "{found:?}");
        !found.is_empty()
    };
    let flag = FLAGS.iter().find(|(ty, _)| *ty == case.result);
    if let Some((_, flag)) = flag {
        let call = format!("{flag}({})", case.call).leak();
        let result = "bool";
        let answer = Case {
            result,
            call,
            ..*case
        };
        assert_eq!(sinks(head, &answer, &accepted, "public"), [], "{call}");
        assert!(is_secret(&[]), "{}", case.call);
        format!("{names}. The answer is public, and the secret in it always secret.")
    } else if is_secret(&[]) {
        format!("{names}. The result is always secret.")
    } else if !accepted.is_empty() && !is_secret(&accepted) {
        format!("{names}. The result is public.")
    } else {
        names
    }
}

pub fn check(module: &str, head: &str, cases: &[Case]) {
    let expected: BTreeSet<_> = (cases.iter())
        .map(|case| (case.row.to_string(), secrets(head, case)))
        .collect();
    let mut written: BTreeSet<_> = rows(module).into_iter().collect();
    written.retain(|(row, secrets)| !(has_no_parameter(row) && secrets == "—"));
    assert_eq!(written, expected, "{module}");
}
