use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use milkybar_host::json::Json;
use milkybar_vm::Profile;

use super::Request;
use super::bundle::LANGUAGE_NAMES;
use crate::flags::{Args, usage};

const FORMAT: &str = "milkybar-project-1";
const DEFAULT_OUT: &str = "build";
const SET_BY_THE_FILE: [&str; 6] = [
    "--entry",
    "--profile",
    "--gas",
    "--out",
    "--stdin-filename",
    "--library",
];

/// A target of a valid project file. `root` and `out` include the directory of the file.
#[derive(Debug)]
pub struct Target {
    pub name: String,
    pub root: String,
    pub entry: Option<String>,
    pub profile: Profile,
    pub out: PathBuf,
}

/// Reads and validates a whole project file without opening any root.
pub fn load(file: &str) -> Result<Vec<Target>, String> {
    let bytes = fs::read(file).map_err(|e| format!("failed to read {file}: {e}"))?;
    let invalid = |what: String| format!("invalid project file {file}: {what}");
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| invalid(format!("invalid UTF-8 at byte {}", e.valid_up_to())))?;
    let project = Json::parse(text).map_err(invalid)?;
    let project = Object::new(&project, String::new()).map_err(invalid)?;
    for (field, supported) in [("format", &[FORMAT][..]), ("language", &LANGUAGE_NAMES)] {
        let found = project.text(field).map_err(invalid)?;
        if !supported.contains(&found) {
            return Err(format!(
                "unsupported project file {file}: `{field}` is {}, and this compiler reads `{}`",
                Json::from(found),
                supported.join("` or `")
            ));
        }
    }
    let dir = Path::new(file).parent().unwrap_or(Path::new(""));
    project.targets(dir).map_err(invalid)
}

pub struct Object<'a> {
    at: String,
    fields: &'a BTreeMap<String, Json>,
}

impl<'a> Object<'a> {
    pub fn new(value: &'a Json, at: String) -> Result<Self, String> {
        match value {
            Json::Obj(fields) => Ok(Self { at, fields }),
            _ if at.is_empty() => Err("the file needs an object".into()),
            _ => Err(format!("`{at}` needs an object")),
        }
    }

    fn path(&self, field: &str) -> String {
        let field = field.escape_debug();
        if self.at.is_empty() {
            field.to_string()
        } else {
            format!("{}.{field}", self.at)
        }
    }

    pub fn close(&self, known: &[&str]) -> Result<(), String> {
        match self.fields.keys().find(|f| !known.contains(&f.as_str())) {
            Some(unknown) => Err(format!("unknown field `{}`", self.path(unknown))),
            None => Ok(()),
        }
    }

    pub fn required(&self, field: &str) -> Result<&'a Json, String> {
        (self.fields.get(field)).ok_or_else(|| format!("missing field `{}`", self.path(field)))
    }

    pub fn text(&self, field: &str) -> Result<&'a str, String> {
        match self.required(field)? {
            Json::Str(text) => Ok(text),
            _ => Err(self.needs(field, "a string")),
        }
    }

    pub fn needs(&self, field: &str, what: &str) -> String {
        format!("`{}` needs {what}", self.path(field))
    }

    fn matching(
        &self,
        field: &str,
        valid: fn(&str) -> bool,
        what: &str,
    ) -> Result<&'a str, String> {
        let text = self.text(field)?;
        if valid(text) {
            Ok(text)
        } else {
            let needs = self.needs(field, what);
            Err(format!("{needs}, got {}", Json::from(text)))
        }
    }

    fn relative_path(&self, field: &str) -> Result<&'a str, String> {
        self.matching(
            field,
            is_relative_path,
            "a relative path with forward slashes and without `.`, `..`, an empty part, a backslash or a colon",
        )
    }

    fn targets(&self, dir: &Path) -> Result<Vec<Target>, String> {
        self.close(&["format", "language", "out", "targets"])?;
        let out = if self.fields.contains_key("out") {
            self.relative_path("out")?
        } else {
            DEFAULT_OUT
        };
        let out = dir.join(out);
        let Json::Arr(items) = self.required("targets")? else {
            return Err(self.needs("targets", "an array"));
        };
        if items.is_empty() {
            return Err(self.needs("targets", "at least one target"));
        }
        let mut targets: Vec<Target> = Vec::with_capacity(items.len());
        for (at, item) in items.iter().enumerate() {
            let item = Object::new(item, format!("targets[{at}]"))?;
            let target = item.target(dir, &out)?;
            let same = |other: &Target| other.name.eq_ignore_ascii_case(&target.name);
            if let Some(first) = targets.iter().position(same) {
                return Err(format!(
                    "`targets[{at}].name` is `{}` and `targets[{first}].name` is `{}`; names must differ in more than case",
                    target.name, targets[first].name
                ));
            }
            targets.push(target);
        }
        Ok(targets)
    }

    fn target(&self, dir: &Path, out: &Path) -> Result<Target, String> {
        self.close(&["name", "root", "entry", "profile"])?;
        let name = self.matching("name", is_target_name, "ASCII letters, digits, `-` or `_`")?;
        let root = self.relative_path("root")?;
        let entry = (self.fields.contains_key("entry"))
            .then(|| self.matching("entry", is_identifier, "an identifier"))
            .transpose()?;
        let profile = match self.fields.get("profile") {
            Some(profile) => Object::new(profile, self.path("profile"))?.profile()?,
            None => Profile::default_profile(),
        };
        Ok(Target {
            name: name.to_string(),
            root: resolve(dir, root),
            entry: entry.map(str::to_string),
            profile,
            out: out.join(name),
        })
    }

    fn profile(&self) -> Result<Profile, String> {
        const GAS: &str = "gas_limit";
        self.close(&["name", GAS])?;
        match self.text("name")? {
            "default" if self.fields.contains_key(GAS) => {
                let path = self.path(GAS);
                Err(format!("`{path}` is only for the profile `researcher`"))
            }
            "default" => Ok(Profile::default_profile()),
            "researcher" => {
                let what = "a positive decimal string of at most 64 bits, without leading zeros";
                let gas = self.matching(GAS, |text| gas_limit(text).is_some(), what)?;
                let profile = Profile::researcher(gas_limit(gas).expect("a valid gas limit"));
                (profile.validate()).map_err(|e| format!("`{}`: {e}", self.path(GAS)))?;
                Ok(profile)
            }
            other => {
                let needs = self.needs("name", "`default` or `researcher`");
                Err(format!("{needs}, got {}", Json::from(other)))
            }
        }
    }
}

fn is_relative_path(path: &str) -> bool {
    !path.contains(['\\', ':']) && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn is_target_name(name: &str) -> bool {
    let valid = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    !name.is_empty() && name.bytes().all(valid)
}

pub fn is_identifier(name: &str) -> bool {
    let valid = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    !name.starts_with(|c: char| c.is_ascii_digit()) && !name.is_empty() && name.bytes().all(valid)
}

fn gas_limit(text: &str) -> Option<u64> {
    let decimal = !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit());
    decimal.then(|| text.parse().ok()).flatten()
}

fn resolve(dir: &Path, root: &str) -> String {
    let path = dir.join(root).to_string_lossy().into_owned();
    if path == "-" { "./-".into() } else { path }
}

fn listed(targets: &[Target]) -> String {
    let names: Vec<_> = targets.iter().map(|t| format!("`{}`", t.name)).collect();
    names.join(", ")
}

pub fn select<'t>(
    cmd: &str,
    args: &Args,
    targets: &'t [Target],
) -> Result<Vec<&'t Target>, String> {
    let names = &args.operands;
    let missing = |name: &&String| targets.iter().all(|t| t.name != **name);
    if let Some(name) = names.iter().find(missing) {
        let targets = listed(targets);
        return Err(format!(
            "the project has no target `{name}`; its targets are {targets}"
        ));
    }
    let selected: Vec<_> = (targets.iter())
        .filter(|t| names.is_empty() || names.contains(&t.name))
        .collect();
    let single = if matches!(cmd, "run" | "audit" | "inspect") {
        format!("`{cmd}`")
    } else if args.has("--json") {
        "`--json`".into()
    } else {
        return Ok(selected);
    };
    if selected.len() == 1 {
        Ok(selected)
    } else {
        let targets = listed(targets);
        Err(format!("{single} needs exactly one target of {targets}"))
    }
}

pub fn main(cmd: &str, args: &Args, file: &str) -> ! {
    if let Some((flag, _)) = args.flags().find(|(f, _)| SET_BY_THE_FILE.contains(f)) {
        usage(cmd, &format!("`{flag}` cannot be used with --project"));
    }
    let targets = load(file).unwrap_or_else(|e| usage(cmd, &e));
    let selected = select(cmd, args, &targets).unwrap_or_else(|e| usage(cmd, &e));
    let requests: Vec<_> = (selected.iter())
        .map(|t| {
            let profile = || t.profile.clone();
            let request = Request::new(
                cmd,
                args,
                &t.root,
                t.entry.as_deref(),
                Some(&t.out),
                profile,
            );
            (*t, request)
        })
        .collect();
    let mut status = 0;
    for (target, request) in &requests {
        if requests.len() > 1 {
            println!("target {}: {}", target.name, target.root);
        }
        status = status.max(request.fulfil());
    }
    process::exit(status)
}
