mod event;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use milkybar_host::json::{Json, escaped};
use milkybar_lang::module::relative;
use milkybar_lang::preview::{Claim, Compromise, Curve, HeldValue, MAX_SESSIONS, Name};
use milkybar_lang::{SourceMap, Span, Type};
use milkybar_lower::{ArgLayout, Manifest, ResultLayout};
use milkybar_proto::drive::Schedule;
use milkybar_proto::encoding::Encoding;
use milkybar_proto::events::Machine;
use milkybar_proto::manifest::{
    EVENT_FORMAT_1, EVENT_FORMAT_2, FORMAT as FORMAT_OF_STEPS, sha256_hex,
};
use milkybar_proto::plan::Repr;
use milkybar_proto::{
    Backend, Call, Channel, Entry, EntryKind, GlobalVerify, Message, NOGROUP, Role, Slot, Ty, Var,
    slots_len,
};
use milkybar_vm::profile::ProfileName;
use milkybar_vm::{Profile, VerifiedArtifact};

use super::events;
use super::project::is_identifier;
use super::report::Status;
use super::scan::described;
use super::session::{Entries, Entry as RunEntry, Runnable};
use crate::exec::{
    Code, MapFile, MapLink, SharedCode, Sidecar, map_path, sidecar_path, verify_artifact,
};

const FORMAT: &str = "milkybar-build-1";
const LANGUAGE: &str = "milkybar-0.1";
/// Every name of the one language revision that this compiler reads.
pub const LANGUAGE_NAMES: [&str; 2] = [LANGUAGE, "unified-0.3"];
const ISA: &str = "vm-isa-2";
const GAS_SCHEDULE: &str = "mb-vm-gas-v2";
const MANIFEST: &str = "build.json";
const SELECTED: &str = "current";
const BUILDS: &str = "builds";
const FILE_KINDS: [&str; 5] = [
    BYTECODE,
    PROTOCOL_MANIFEST,
    ENTRY_MANIFEST,
    SOURCE_MAP,
    "generated_source",
];
pub const BYTECODE: &str = "bytecode";
pub const PROTOCOL_MANIFEST: &str = "protocol_manifest";
pub const ENTRY_MANIFEST: &str = "entry_manifest";
pub const SOURCE_MAP: &str = "source_map";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Protocol,
    Function,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Protocol => "protocol",
            Self::Function => "function",
        }
    }

    fn manifest_kind(self) -> &'static str {
        match self {
            Self::Protocol => PROTOCOL_MANIFEST,
            Self::Function => ENTRY_MANIFEST,
        }
    }
}

pub struct Payload {
    pub path: String,
    pub kind: &'static str,
    pub bytes: Vec<u8>,
}

pub struct Draft<'a> {
    pub entry: &'a str,
    pub kind: Kind,
    pub profile: &'a Profile,
    pub contracts: bool,
    pub sources: &'a SourceMap,
    pub files: Vec<Payload>,
    pub manifest: String,
}

#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = (fs::metadata(a), fs::metadata(b));
    a.and_then(|x| b.map(|y| x.dev() == y.dev() && x.ino() == y.ino()))
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn same_file(a: &Path, b: &Path) -> bool {
    let canonical = |path: &Path| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canonical(a) == canonical(b)
}

fn staging_directory(parent: &Path, purpose: &str) -> Result<PathBuf, String> {
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    let mut attempt = 0;
    loop {
        let candidate = parent.join(format!(".milkybar-{purpose}-{attempt}"));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => attempt += 1,
            Err(e) => {
                return Err(format!(
                    "failed to create staging directory {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
}

fn profile_json(profile: &Profile) -> Json {
    let max_role_instances = match profile.name {
        ProfileName::Default => 1_024,
        ProfileName::Researcher | ProfileName::Custom => 65_536,
    };
    Json::obj([
        ("name", profile.name.as_str().into()),
        ("gas_limit", profile.gas_limit.to_string().into()),
        (
            "stack_words_per_frame",
            profile.stack_words_per_frame.into(),
        ),
        ("call_depth", profile.call_depth.into()),
        ("memory_bytes", profile.memory_bytes.to_string().into()),
        ("max_integer_bits", profile.max_integer_bits().into()),
        ("max_role_instances", max_role_instances.into()),
    ])
}

impl Draft<'_> {
    fn root(&self) -> &str {
        self.sources.paths().next().unwrap_or_default()
    }

    fn json(&self) -> Json {
        let root = self.root();
        let sources: BTreeMap<_, _> = (self.sources.files())
            .map(|(_, path, text)| (relative(root, path), sha256_hex(text.as_bytes())))
            .collect();
        let files: BTreeMap<_, _> = (self.files.iter())
            .map(|f| (f.path.as_str(), (sha256_hex(&f.bytes), f.kind)))
            .collect();
        let sources = (sources.into_iter())
            .map(|(path, sha256)| Json::obj([("path", path.into()), ("sha256", sha256.into())]));
        let files = files.into_iter().map(|(path, (sha256, kind))| {
            Json::obj([
                ("path", path.into()),
                ("sha256", sha256.into()),
                ("kind", kind.into()),
            ])
        });
        Json::obj([
            ("format", FORMAT.into()),
            ("language", LANGUAGE.into()),
            (
                "compiler",
                concat!("milkybar ", env!("CARGO_PKG_VERSION")).into(),
            ),
            ("root", relative(root, root).into()),
            ("entry", self.entry.into()),
            ("kind", self.kind.as_str().into()),
            ("isa", ISA.into()),
            ("gas_schedule", GAS_SCHEDULE.into()),
            ("profile", profile_json(self.profile)),
            ("contracts", Json::Bool(self.contracts)),
            ("sources", Json::Arr(sources.collect())),
            ("files", Json::Arr(files.collect())),
            ("manifest", self.manifest.as_str().into()),
        ])
    }

    fn check_destination(&self, home: &Path, dest: &Path) -> Result<(), String> {
        let written = [
            home.to_path_buf(),
            home.join(BUILDS),
            home.join(SELECTED),
            dest.to_path_buf(),
        ];
        for input in self.sources.paths().map(Path::new) {
            if let Some(path) = written.iter().find(|path| same_file(input, path)) {
                return Err(format!(
                    "refusing to write {}: it is the same file as the input {}",
                    path.display(),
                    input.display()
                ));
            }
        }
        for path in &written[..2] {
            if fs::symlink_metadata(path).is_ok() && !path.is_dir() {
                return Err(format!(
                    "refusing to replace {}: it is not a directory",
                    path.display()
                ));
            }
        }
        let Some(selected) = selected(home)?.filter(|build| build.exists()) else {
            return Ok(());
        };
        let path = selected.join(MANIFEST);
        let owner = fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|text| Json::parse(&text));
        let ours = self.json();
        let same = |key| owner.as_ref().is_ok_and(|o| o.get(key) == ours.get(key));
        if ["format", "root", "entry", "kind"].into_iter().all(same) {
            Ok(())
        } else {
            Err(format!(
                "refusing to replace the selected build {}: it was not built from `{}` in {}; choose another --out",
                selected.display(),
                self.entry,
                self.root()
            ))
        }
    }

    pub fn publish(&self, out: &Path) -> Result<PathBuf, String> {
        let home = out.join(self.entry);
        let manifest = format!("{}\n", self.json());
        let id = sha256_hex(manifest.as_bytes());
        let builds = home.join(BUILDS);
        let dest = builds.join(&id);
        self.check_destination(&home, &dest)?;
        fs::create_dir_all(&builds)
            .map_err(|e| format!("failed to create {}: {e}", builds.display()))?;
        let stage = staging_directory(&home, "build")?;
        let published = self.publish_from(&stage, &home, &dest, &id, &manifest);
        let _ = fs::remove_dir_all(&stage);
        published.map(|()| dest)
    }

    fn publish_from(
        &self,
        stage: &Path,
        home: &Path,
        dest: &Path,
        id: &str,
        manifest: &str,
    ) -> Result<(), String> {
        let bundle = stage.join("bundle");
        fs::create_dir(&bundle).map_err(|e| format!("{}: {e}", bundle.display()))?;
        let payloads = self.files.iter().map(|f| (f.path.as_str(), &f.bytes[..]));
        for (path, bytes) in payloads.chain([(MANIFEST, manifest.as_bytes())]) {
            write_new(&bundle.join(path), bytes)?;
        }
        load(&bundle).map_err(|e| format!("the staged build is invalid: {}", e.message))?;
        if let Err(e) = fs::rename(&bundle, dest) {
            if !dest.is_dir() {
                return Err(format!("{}: {e}", dest.display()));
            }
            load_selected(dest, id).map_err(|e| {
                format!(
                    "the existing build {} is damaged ({}); remove it and build again",
                    dest.display(),
                    e.message
                )
            })?;
        }
        let pointer = stage.join(SELECTED);
        write_new(&pointer, format!("{id}\n").as_bytes())?;
        let selected = home.join(SELECTED);
        fs::rename(&pointer, &selected).map_err(|e| format!("{}: {e}", selected.display()))
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::File::create_new(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn selected(home: &Path) -> Result<Option<PathBuf>, String> {
    let pointer = home.join(SELECTED);
    match fs::symlink_metadata(&pointer) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", pointer.display())),
        Ok(_) => {}
    }
    let id = fs::read_to_string(&pointer).map_err(|e| format!("{}: {e}", pointer.display()))?;
    match id.strip_suffix('\n').filter(|id| is_digest(id)) {
        Some(id) => Ok(Some(home.join(BUILDS).join(id))),
        None => Err(format!("{} does not select a build", pointer.display())),
    }
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invalid {
    pub status: Status,
    pub message: String,
}

impl Invalid {
    pub fn within(self, place: &str) -> Self {
        Self {
            message: format!("{place}: {}", self.message),
            ..self
        }
    }
}

impl From<String> for Invalid {
    fn from(message: String) -> Self {
        Self {
            status: Status::Failed,
            message,
        }
    }
}

impl From<&str> for Invalid {
    fn from(message: &str) -> Self {
        message.to_string().into()
    }
}

pub fn unsupported(message: String) -> Invalid {
    Invalid {
        status: Status::Unsupported,
        message,
    }
}

struct Artifact {
    verified: VerifiedArtifact,
    map: Option<SharedCode>,
}

pub struct Bundle {
    pub entry: String,
    pub kind: Kind,
    pub profile: Profile,
    /// The root and then the other sources, without their text.
    pub sources: SourceMap,
    /// The recorded goals in the words of `scan`.
    pub goals: Vec<String>,
    /// What is unsafe in more than one session, as far as the manifest tells.
    pub role_nonce: Option<RoleNonce>,
    backend: &'static Backend,
    roles: Vec<Role>,
    messages: Vec<Message>,
    encodings: Vec<Encoding>,
    variants: Vec<Option<Encoding>>,
    calls: Vec<Call>,
    global_verify: Option<GlobalVerify>,
    draws: Vec<usize>,
    unencodable: HashMap<(String, u64), usize>,
    sent: HashMap<usize, Span>,
    artifacts: HashMap<String, Artifact>,
    parts: HashMap<String, (String, Sidecar)>,
    machine: Option<Machine>,
    /// The slots of each draw, by the entry and the tag with which it asks for them.
    draw_tags: HashMap<(String, u64), usize>,
}

impl Bundle {
    /// The build of a protocol with handlers.
    pub fn events(&self) -> Option<events::Runnable<'_>> {
        Some(events::Runnable {
            machine: self.machine.as_ref()?,
            sources: &self.sources,
            entries: self.entries(),
            draws: (self.draw_tags.iter())
                .map(|((symbol, tag), &slots)| ((symbol.as_str(), *tag), slots))
                .collect(),
            backend: self.backend,
        })
    }

    fn entries(&self) -> Entries<'_> {
        (self.parts.iter())
            .map(|(symbol, (artifact, sidecar))| {
                let entry = RunEntry {
                    manifest: &sidecar.manifest,
                    code: sidecar.code.sites(&self.artifacts[artifact].verified),
                    has_sites: sidecar.code.has_sites(),
                };
                (symbol.as_str(), entry)
            })
            .collect()
    }

    pub fn runnable(&self) -> Runnable<'_> {
        Runnable {
            protocol: &self.entry,
            sources: &self.sources,
            schedule: Schedule {
                roles: &self.roles,
                messages: &self.messages,
                calls: &self.calls,
                global_verify: self.global_verify.as_ref(),
                backend: self.backend,
                variants: &self.variants,
            },
            entries: self.entries(),
            draw_lens: self.draws.clone(),
            draw_sites: HashMap::new(),
            unencodable: (self.unencodable.iter())
                .map(|((symbol, tag), &message)| ((symbol.as_str(), *tag), message))
                .collect(),
            sent: self.sent.clone(),
        }
    }

    pub fn message_encoding(&self, message: usize) -> Encoding {
        self.encodings[message].clone()
    }

    pub fn root(&self) -> &str {
        self.sources.paths().next().unwrap_or_default()
    }
}

pub fn open(dir: &Path) -> Result<Bundle, Invalid> {
    if fs::symlink_metadata(dir.join(MANIFEST)).is_ok() {
        return load(dir);
    }
    let build = selected(dir)?.ok_or_else(|| {
        format!(
            "{} holds no build: it has neither `{MANIFEST}` nor `{SELECTED}`",
            dir.display()
        )
    })?;
    let id = build.file_name().unwrap_or_default().to_string_lossy();
    load_selected(&build, &id)
}

fn load_selected(dir: &Path, id: &str) -> Result<Bundle, Invalid> {
    let manifest = read_file(dir, MANIFEST)?;
    if sha256_hex(&manifest) != id {
        return Err(format!("`{MANIFEST}` does not match the build's name").into());
    }
    load_manifest(dir, &manifest)
}

fn load(dir: &Path) -> Result<Bundle, Invalid> {
    load_manifest(dir, &read_file(dir, MANIFEST)?)
}

fn read_file(dir: &Path, path: &str) -> Result<Vec<u8>, String> {
    let mut at = dir.to_path_buf();
    for part in path.split('/') {
        at.push(part);
        let metadata =
            fs::symlink_metadata(&at).map_err(|e| format!("cannot read `{path}`: {e}"))?;
        if metadata.is_symlink() {
            return Err(format!("`{path}` goes through a symlink"));
        }
    }
    fs::read(&at).map_err(|e| format!("cannot read `{path}`: {e}"))
}

fn closed(json: &Json, what: &str, keys: &[&str]) -> Result<(), String> {
    let Json::Obj(fields) = json else {
        return Err(format!("{what} is not an object"));
    };
    match fields.keys().find(|key| !keys.contains(&key.as_str())) {
        Some(key) => Err(format!("{what} has an unknown field `{key}`")),
        None => Ok(()),
    }
}

fn flag(json: &Json, key: &str) -> Result<bool, String> {
    match json.get(key)? {
        Json::Bool(value) => Ok(*value),
        _ => Err(format!("`{key}` is not a boolean")),
    }
}

fn index(json: &Json, key: &str) -> Result<usize, String> {
    usize::try_from(json.get(key)?.num()?).map_err(|_| format!("`{key}` is out of range"))
}

fn text<'a>(json: &'a Json, key: &str) -> Result<&'a str, String> {
    let value = json.get(key)?.str()?;
    if value.is_empty() {
        return Err(format!("`{key}` is empty"));
    }
    Ok(value)
}

fn state_fields<T>(
    role: &Json,
    state_len: usize,
    read: impl Fn(&Json, Range<usize>) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let mut end = 0;
    let fields = (role.get("state")?.arr()?.iter())
        .map(|field| {
            let start = index(field, "offset")?;
            if start != end {
                let name = text(field, "var")?;
                return Err(format!("the field `{name}` has a bad `offset`"));
            }
            end = (start.checked_add(index(field, "len")?)).ok_or("the state is too long")?;
            read(field, start..end)
        })
        .collect::<Result<Vec<_>, String>>()?;
    if end == state_len {
        Ok(fields)
    } else {
        Err("a role has a bad `state_len`".into())
    }
}

fn state_of_steps(role: &Json, state_len: usize) -> Result<Vec<Var>, String> {
    state_fields(role, state_len, |field, bytes| {
        let is_marked = field.get("persistent").is_ok();
        Ok(Var {
            name: text(field, "var")?.to_string(),
            ty: Ty::Bytes(bytes.len()),
            offset: bytes.start,
            persistent: is_marked && flag(field, "persistent")?,
        })
    })
}

pub struct RoleNonce {
    pub nonce: String,
    pub role: String,
    pub masked: String,
}

fn masking_role_nonce(nested: &Json) -> Result<Option<RoleNonce>, String> {
    let threat = nested.get("threat")?;
    let mut checked = Vec::new();
    if *threat != Json::Null {
        for count in threat.get("sessions")?.arr()? {
            checked.push((text(count, "role")?, count.get("sessions")?.num()?));
        }
    }
    for draw in nested.get("draws")?.arr()? {
        let (role, nonce, ty) = (text(draw, "role")?, text(draw, "var")?, text(draw, "type")?);
        let can_mask = ty == "Scalar" || draw.get("encoding").is_ok();
        let listed = checked.iter().find(|(name, _)| *name == role);
        let sessions = listed.or_else(|| checked.iter().max_by_key(|(_, count)| *count));
        let is_checked = sessions.is_some_and(|(_, count)| *count > 1);
        if *draw.get("step")? != Json::Null || !can_mask || is_checked {
            continue;
        }
        let mut fields = Vec::new();
        for declared in nested.get("roles")?.arr()? {
            if text(declared, "name")? == role {
                fields = declared.get("state")?.arr()?.iter().collect();
            }
        }
        let field = |name: &str| {
            let mut named = fields.iter();
            named.find(|field| text(field, "var").is_ok_and(|var| var == name))
        };
        let kept = field(nonce).map(|field| text(field, "label")).transpose()?;
        if kept.is_some_and(|label| label != "nonce") {
            continue;
        }
        for message in nested.get("messages")?.arr()? {
            let masked = text(message, "var")?;
            let is_sent = message.get("channel")?.str()? == "wire"
                && text(message, "from")? == role
                && text(message, "type")? == ty;
            let is_masked = |field| -> Result<bool, String> {
                Ok(text(field, "label")? == "let" && flag(field, "secret")?)
            };
            if is_sent && field(masked).map_or(Ok(true), |field| is_masked(field))? {
                return Ok(Some(RoleNonce {
                    nonce: nonce.to_string(),
                    role: role.to_string(),
                    masked: masked.to_string(),
                }));
            }
        }
    }
    Ok(None)
}

fn read_claims(nested: &Json) -> Result<Vec<Claim>, Invalid> {
    let threat = nested.get("threat")?;
    if *threat != Json::Null && !is_known_threat(threat).unwrap_or(false) {
        return Err(unsupported(
            "this `threat` is not supported in a unified build".into(),
        ));
    }
    let roles = nested.get("roles")?.arr()?.iter();
    let roles = roles.map(|role| role.get("name")?.str());
    let roles = roles.collect::<Result<Vec<_>, String>>()?;
    let goals = nested.get("goals")?.arr()?.iter().map(|goal| {
        let known = recorded_claim(goal, &roles).ok().flatten();
        known.ok_or_else(|| {
            unsupported("one of the `goals` is not supported in a unified build".into())
        })
    });
    goals.collect()
}

fn is_known_threat(threat: &Json) -> Result<bool, String> {
    for role in threat.get("corrupt")?.arr()? {
        role.str()?;
    }
    for session in threat.get("sessions")?.arr()? {
        text(session, "role")?;
        if !(1..=u64::from(MAX_SESSIONS)).contains(&session.get("sessions")?.num()?) {
            return Ok(false);
        }
    }
    for leak in threat.get("leaks")?.arr()? {
        text(leak, "owner")?;
        text(leak, "var")?;
        if *leak.get("after_step")? != Json::Null {
            text(leak, "after_step")?;
        }
    }
    let passive = flag(threat, "passive")?;
    Ok(match threat.get("network")? {
        Json::Null => !passive,
        network => network.str()? == if passive { "passive" } else { "active" },
    })
}

/// What a recorded goal says. There is none for an unknown form, or for names that a protocol with
/// the `declared` roles cannot have.
fn recorded_claim(goal: &Json, declared: &[&str]) -> Result<Option<Claim>, String> {
    let names = |key| -> Result<Vec<Name>, String> {
        let names = goal.get(key)?.arr()?.iter().map(|name| {
            Ok(Name {
                text: name.str()?.to_string(),
                span: Span::new(0, 0),
            })
        });
        names.collect()
    };
    let held = |role: &Name, value: &Name| HeldValue {
        role: role.clone(),
        value: value.clone(),
    };
    let (roles, vars) = (names("roles")?, names("vars")?);
    let is_name = |name: &Name| is_identifier(&name.text);
    let is_role = |name: &Name| declared.contains(&name.text.as_str());
    if !(roles.iter().all(is_role) && roles.iter().chain(&vars).all(is_name)) {
        return Ok(None);
    }
    let forward = flag(goal, "forward")?;
    let claim = match (goal.get("kind")?.str()?, &roles[..], &vars[..]) {
        ("secrecy", [role], [value]) => Claim::Secrecy {
            value: held(role, value),
            compromise: forward.then_some(Compromise::Forward { after_step: None }),
        },
        _ if forward => return Ok(None),
        ("zero_knowledge", [role], [value]) => Claim::ZeroKnowledge(held(role, value)),
        ("soundness", [verifier, role], [value]) => Claim::Soundness {
            verifier: verifier.clone(),
            value: held(role, value),
        },
        ("agreement", [verifier, peer], [_, ..]) => Claim::Agreement {
            verifier: verifier.clone(),
            peer: peer.clone(),
            values: vars,
            injective: flag(goal, "injective")?,
        },
        _ => return Ok(None),
    };
    Ok(Some(claim))
}

fn inventory<'a>(
    json: &'a Json,
    key: &str,
    fields: &[&str],
) -> Result<BTreeMap<&'a str, &'a Json>, String> {
    let mut paths = BTreeMap::new();
    let mut last = None;
    for item in json.get(key)?.arr()? {
        closed(item, &format!("an item of `{key}`"), fields)?;
        let path = text(item, "path")?;
        if last.is_some_and(|last| last >= path) {
            return Err(format!("`{key}` is not sorted by distinct paths"));
        }
        if !is_digest(item.get("sha256")?.str()?) {
            return Err(format!("the digest of `{path}` is malformed"));
        }
        last = Some(path);
        paths.insert(path, item);
    }
    if paths.is_empty() {
        return Err(format!("`{key}` is empty"));
    }
    Ok(paths)
}

fn stays_inside(path: &str) -> bool {
    !path.contains(['\\', ':'])
        && (path.split('/')).all(|part| !matches!(part, "" | "." | ".."))
        && path != MANIFEST
}

fn recorded_profile(json: &Json) -> Result<Profile, Invalid> {
    let gas = json.get("gas_limit")?.str()?;
    let profile = match json.get("name")?.str()? {
        "default" => Profile::default_profile(),
        "researcher" => Profile::researcher(
            gas.parse()
                .map_err(|_| format!("bad gas limit `{gas}` in the profile"))?,
        ),
        name => return Err(unsupported(format!("unsupported profile `{name}`"))),
    };
    profile.validate().map_err(|e| e.to_string())?;
    if *json != profile_json(&profile) {
        return Err("the recorded profile does not match its name".into());
    }
    Ok(profile)
}

fn load_manifest(dir: &Path, manifest: &[u8]) -> Result<Bundle, Invalid> {
    let manifest =
        std::str::from_utf8(manifest).map_err(|_| format!("`{MANIFEST}` is not UTF-8"))?;
    let json = Json::parse(manifest).map_err(|e| format!("`{MANIFEST}` is malformed: {e}"))?;
    for (key, supported) in [
        ("format", &[FORMAT][..]),
        ("language", &LANGUAGE_NAMES),
        ("isa", &[ISA]),
        ("gas_schedule", &[GAS_SCHEDULE]),
    ] {
        let found = json.get(key)?.str()?;
        if !supported.contains(&found) {
            return Err(unsupported(format!(
                "unsupported build {key} `{found}` (expected `{}`)",
                supported.join("` or `")
            )));
        }
    }
    closed(
        &json,
        "the build manifest",
        &[
            "format",
            "language",
            "compiler",
            "root",
            "entry",
            "kind",
            "isa",
            "gas_schedule",
            "profile",
            "contracts",
            "sources",
            "files",
            "manifest",
        ],
    )?;
    text(&json, "compiler")?;
    flag(&json, "contracts")?;
    let kind = match json.get("kind")?.str()? {
        "protocol" => Kind::Protocol,
        "function" => Kind::Function,
        other => return Err(format!("unknown build kind `{other}`").into()),
    };
    let profile = recorded_profile(json.get("profile")?)?;
    let sources = inventory(&json, "sources", &["path", "sha256"])?;
    let root = text(&json, "root")?;
    if !sources.contains_key(root) {
        return Err(format!("the root `{root}` is not in `sources`").into());
    }
    let others = sources.keys().copied().filter(|path| *path != root);
    let paths = std::iter::once(root).chain(others).map(escaped);
    let sources = SourceMap::without_text(paths);
    let mut files = HashMap::new();
    for (path, item) in inventory(&json, "files", &["path", "sha256", "kind"])? {
        if !stays_inside(path) {
            return Err(format!("`{path}` is not a normalized path in the build").into());
        }
        let kind = item.get("kind")?.str()?;
        if !FILE_KINDS.contains(&kind) {
            return Err(format!("`{path}` has the unknown kind `{kind}`").into());
        }
        let bytes = read_file(dir, path)?;
        if sha256_hex(&bytes) != item.get("sha256")?.str()? {
            return Err(format!("`{path}` does not match its recorded digest").into());
        }
        files.insert(path, (kind, bytes));
    }
    let mut bundle = Bundle {
        entry: text(&json, "entry")?.to_string(),
        kind,
        profile,
        sources,
        goals: Vec::new(),
        role_nonce: None,
        backend: &NOGROUP,
        roles: Vec::new(),
        messages: Vec::new(),
        encodings: Vec::new(),
        variants: Vec::new(),
        calls: Vec::new(),
        global_verify: None,
        draws: Vec::new(),
        unencodable: HashMap::new(),
        sent: HashMap::new(),
        artifacts: HashMap::new(),
        parts: HashMap::new(),
        machine: None,
        draw_tags: HashMap::new(),
    };
    let path = text(&json, "manifest")?;
    let files = Files(files);
    let nested = files.text(path, kind.manifest_kind())?;
    match kind {
        Kind::Function => {
            let artifact = (path.strip_suffix(".manifest.json"))
                .ok_or_else(|| format!("`{path}` names no artifact"))?;
            let entry = bundle.entry.clone();
            bundle.add_entry(&files, artifact, path, &entry)?;
        }
        Kind::Protocol => {
            let nested =
                Json::parse_escaped(nested).map_err(|e| format!("`{path}` is malformed: {e}"))?;
            let format = nested.get("format")?.str()?;
            bundle.check_shared(&nested, &json)?;
            match format {
                FORMAT_OF_STEPS => {
                    bundle.goals = read_claims(&nested)?.iter().map(described).collect();
                    bundle.role_nonce = masking_role_nonce(&nested)?;
                    bundle.add_protocol(&nested, &files)?;
                }
                EVENT_FORMAT_1 | EVENT_FORMAT_2 => bundle.add_events(&nested, &files)?,
                _ => unreachable!("checked with the rest of the manifest"),
            }
        }
    }
    Ok(bundle)
}

fn arg_lens(manifest: &Manifest) -> impl Iterator<Item = Option<u64>> {
    manifest.args.iter().map(|arg| match arg.layout {
        ArgLayout::FixedBytes { len, .. } => Some(len),
        ArgLayout::Scalar { .. } | ArgLayout::Wide { .. } | ArgLayout::Bytes { .. } => None,
    })
}

fn result_len(manifest: &Manifest) -> Option<u64> {
    match manifest.result.layout {
        ResultLayout::Unit => Some(0),
        ResultLayout::FixedBytes { len, .. } => Some(len),
        _ => None,
    }
}

struct Files<'a>(HashMap<&'a str, (&'a str, Vec<u8>)>);

impl Files<'_> {
    fn bytes(&self, path: &str, kind: &str) -> Result<&[u8], String> {
        match self.0.get(path) {
            Some((found, bytes)) if *found == kind => Ok(bytes),
            Some((found, _)) => Err(format!("`{path}` is a `{found}`, not a `{kind}`")),
            None => Err(format!("`{path}` is not in `files`")),
        }
    }

    fn text(&self, path: &str, kind: &str) -> Result<&str, String> {
        std::str::from_utf8(self.bytes(path, kind)?).map_err(|_| format!("`{path}` is not UTF-8"))
    }
}

impl Bundle {
    fn add_entry(
        &mut self,
        files: &Files,
        artifact: &str,
        sidecar_file: &str,
        symbol: &str,
    ) -> Result<(), Invalid> {
        let text = files.text(sidecar_file, ENTRY_MANIFEST)?;
        if !self.artifacts.contains_key(artifact) {
            let bytes = files.bytes(artifact, BYTECODE)?;
            let verified =
                verify_artifact(bytes, &self.profile).map_err(|e| format!("`{artifact}`: {e}"))?;
            let artifact = artifact.to_string();
            self.artifacts.insert(
                artifact,
                Artifact {
                    verified,
                    map: None,
                },
            );
        }
        let sidecar = (self.read_sidecar(files, artifact, text))
            .map_err(|e| e.within(&format!("`{sidecar_file}`")))?;
        if sidecar.manifest.symbol != symbol {
            return Err(format!("`{sidecar_file}` is not for the entry `{symbol}`").into());
        }
        if (self.parts)
            .insert(symbol.to_string(), (artifact.to_string(), sidecar))
            .is_some()
        {
            return Err(format!("the entry `{symbol}` is listed twice").into());
        }
        Ok(())
    }

    fn read_sidecar(
        &mut self,
        files: &Files,
        artifact: &str,
        text: &str,
    ) -> Result<Sidecar, Invalid> {
        let json = Json::parse_escaped(text)?;
        let link = MapLink::of(&json)?;
        if json.get("source_path")?.str()? != self.root() {
            return Err("it names another root".into());
        }
        let path = map_path(artifact);
        let sources = &mut self.sources;
        let artifact = (self.artifacts.get_mut(artifact)).expect("a verified artifact");
        let verified = &artifact.verified;
        let code = if let Some(link) = link {
            let invalid = |e: Invalid| e.within("invalid source map");
            if artifact.map.is_none() {
                let map = MapFile::read(files.bytes(&path, SOURCE_MAP)?, &link).map_err(invalid)?;
                let map = map.resolve(verified, sources);
                artifact.map = Some(map.map_err(|e| invalid(e.into()))?);
            }
            let shared = artifact.map.as_ref().expect("a map was read");
            shared.linked(&link).map_err(|e| invalid(e.into()))?
        } else {
            Rc::new(Code::inline(&json, verified, sources)?)
        };
        Ok(Sidecar::read(&json, code, verified, sources)?)
    }

    fn check_shared(&self, nested: &Json, outer: &Json) -> Result<(), Invalid> {
        let format = nested.get("format")?.str()?;
        if ![FORMAT_OF_STEPS, EVENT_FORMAT_1, EVENT_FORMAT_2].contains(&format) {
            return Err(unsupported(format!(
                "unsupported protocol manifest format `{format}`"
            )));
        }
        for key in ["isa", "gas_schedule"] {
            if nested.get(key)? != outer.get(key)? {
                return Err(format!("the manifests disagree on `{key}`").into());
            }
        }
        if nested.get("protocol")?.str()? != self.entry {
            return Err("the manifests name different protocols".into());
        }
        let p = nested.get("profile")?;
        let limits = [
            ("gas_limit", self.profile.gas_limit),
            ("stack_words_per_frame", self.profile.stack_words_per_frame),
            ("call_depth", self.profile.call_depth),
            ("memory_bytes", self.profile.memory_bytes),
        ];
        let mut agrees = p.get("name")?.str()? == self.profile.name.as_str();
        for (key, value) in limits {
            agrees &= p.get(key)?.num()? == value;
        }
        if !agrees {
            return Err("the manifests disagree on the profile".into());
        }
        let digests = |json: &Json, key| -> Result<BTreeMap<String, String>, String> {
            (json.get(key)?.arr()?.iter())
                .map(|f| Ok((escaped(text(f, "path")?), text(f, "sha256")?.to_string())))
                .collect()
        };
        if digests(nested, "files")? != digests(outer, "sources")? {
            return Err("the manifests disagree on the sources".into());
        }
        Ok(())
    }

    fn add_protocol(&mut self, nested: &Json, files: &Files) -> Result<(), Invalid> {
        let curve = match nested.get("group")?.get("group")?.str()? {
            "none" => None,
            name => Some(Curve::named(name).ok_or_else(|| {
                unsupported(format!(
                    "the group `{name}` is not supported in a unified build"
                ))
            })?),
        };
        self.backend = Backend::of_curve(curve);
        let mut wires = 0;
        for m in nested.get("messages")?.arr()? {
            let (ty, channel) = (m.get("type")?.str()?, m.get("channel")?.str()?);
            let (encoding, len) = (m.get("encoding")?.str()?, index(m, "len")?);
            let unknown = || {
                unsupported(format!(
                    "a `{channel}` message of type `{ty}` with the encoding `{encoding}` is not \
                     supported in a unified build"
                ))
            };
            let layout = Encoding::parse(encoding, curve).ok_or_else(unknown)?;
            if !layout.is_of_type(ty) {
                let known = ["Bool", "Counter"].contains(&ty) || Type::integer(ty).is_some();
                return Err(if known {
                    format!("a message of type `{ty}` is not encoded as `{encoding}`").into()
                } else {
                    unknown()
                });
            }
            let channel = match channel {
                "wire" => {
                    let wire = wires;
                    wires += 1;
                    Channel::Wire {
                        step: text(m, "step")?.to_string(),
                        reveal: flag(m, "reveal")?,
                        wire,
                    }
                }
                "knows" => Channel::Known,
                _ => return Err(unknown()),
            };
            let ty = layout.storage();
            if self.backend.wire_len(ty) != len {
                return Err(format!("a message `{encoding}` does not take {len} bytes").into());
            }
            self.messages.push(Message {
                from: text(m, "from")?.to_string(),
                to: text(m, "to")?.to_string(),
                var: text(m, "var")?.to_string(),
                ty,
                channel,
            });
            self.variants.push(layout.varies().then(|| layout.clone()));
            self.encodings.push(layout);
        }
        for d in nested.get("draws")?.arr()? {
            let ty = text(d, "type")?;
            let field = match d.get("encoding") {
                Ok(encoding) => Some((encoding.str()?, index(d, "len")?)),
                Err(_) => None,
            };
            self.draws
                .push(Repr::recorded_draw(ty, field, curve).ok_or_else(|| {
                    unsupported(format!(
                        "a draw of type `{ty}` is not supported in a unified build"
                    ))
                })?);
        }
        for r in nested.get("roles")?.arr()? {
            let name = text(r, "name")?;
            let mut role = Role {
                name: name.to_string(),
                state: Vec::new(),
                state_len: index(r, "state_len")?,
                labels: Vec::new(),
                entries: Vec::new(),
            };
            for e in r.get("entries")?.arr()? {
                let artifact = text(r, "artifact")?;
                let symbol = text(e, "symbol")?;
                self.add_entry(
                    files,
                    artifact,
                    &sidecar_path(artifact, Some(symbol)),
                    symbol,
                )?;
                let entry = self.entry(e, &role)?;
                for rejection in e.get("rejections")?.arr()? {
                    if rejection.get("kind")?.str()? != "encode" {
                        continue;
                    }
                    let message = index(rejection, "message")?;
                    if !entry.outbox.iter().any(|slot| slot.message == message) {
                        return Err(format!("`{symbol}` has bad `rejections`").into());
                    }
                    let tag = rejection.get("tag")?.num()?;
                    self.unencodable.insert((symbol.to_string(), tag), message);
                }
                role.entries.push(entry);
            }
            role.state = state_of_steps(r, role.state_len)?;
            self.roles.push(role);
        }
        for symbol in nested.get("schedule")?.arr()? {
            let symbol = symbol.str()?;
            let call = (self.roles.iter().enumerate()).find_map(|(role, r)| {
                let entry = r.entries.iter().position(|e| e.symbol == symbol)?;
                Some(Call { role, entry })
            });
            self.calls
                .push(call.ok_or_else(|| format!("the schedule names no entry `{symbol}`"))?);
        }
        let mut scheduled: Vec<_> = self.calls.iter().map(|c| (c.role, c.entry)).collect();
        scheduled.sort_unstable();
        scheduled.dedup();
        if scheduled.len() != self.calls.len() || self.calls.len() != self.parts.len() {
            return Err("the schedule does not run every entry once".into());
        }
        let entries = self.roles.iter().flat_map(|r| &r.entries);
        let mut taken: Vec<_> = entries.flat_map(|e| e.draws.iter().copied()).collect();
        taken.sort_unstable();
        if !taken.into_iter().eq(0..self.draws.len()) {
            return Err("the entries do not take every draw once".into());
        }
        match nested.get("global_verify")? {
            Json::Null => {}
            global => self.add_global(global, files)?,
        }
        Ok(())
    }

    fn add_global(&mut self, global: &Json, files: &Files) -> Result<(), Invalid> {
        let (symbol, artifact) = (text(global, "symbol")?, text(global, "artifact")?);
        self.add_entry(
            files,
            artifact,
            &sidecar_path(artifact, Some(symbol)),
            symbol,
        )?;
        let manifest = &self.parts[symbol].1.manifest;
        if index(global, "function_index")? != manifest.function_index {
            return Err(format!("the manifests of `{symbol}` disagree").into());
        }
        let roles = (global.get("roles")?.arr()?.iter())
            .map(|name| {
                let name = name.str()?;
                (self.roles.iter().position(|r| r.name == name))
                    .ok_or_else(|| format!("`{symbol}` reads the unknown role `{name}`"))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let states = roles.iter().map(|&role| self.roles[role].state_len as u64);
        let takes_states = arg_lens(manifest).eq(states.map(Some));
        if !roles.is_sorted_by(|a, b| a < b) || !takes_states {
            return Err(format!("`{symbol}` has bad `roles`").into());
        }
        self.global_verify = Some(GlobalVerify {
            symbol: symbol.to_string(),
            roles,
        });
        Ok(())
    }

    fn entry(&mut self, e: &Json, role: &Role) -> Result<Entry, String> {
        let symbol = text(e, "symbol")?;
        let slots = |key: &str, len: &str, owner: fn(&Message) -> &str| {
            let mut total = 0usize;
            let slots = (e.get(key)?.arr()?.iter())
                .map(|slot| {
                    let (message, offset) = (index(slot, "message")?, index(slot, "offset")?);
                    let owned = (self.messages.get(message)).filter(|m| owner(m) == role.name);
                    let (Some(owned), true) = (owned, offset == total) else {
                        return Err(format!("`{symbol}` has a bad `{key}`"));
                    };
                    total = (total.checked_add(self.backend.wire_len(owned.ty)))
                        .ok_or_else(|| format!("`{symbol}` has a bad `{len}`"))?;
                    Ok(Slot { message, offset })
                })
                .collect::<Result<Vec<_>, String>>()?;
            if index(e, len)? == total {
                Ok((slots, total))
            } else {
                Err(format!("`{symbol}` has a bad `{len}`"))
            }
        };
        let (inbox, inbox_len) = slots("inbox", "inbox_len", |m| &m.to)?;
        let (outbox, outbox_len) = slots("outbox", "outbox_len", |m| &m.from)?;
        let draws = (e.get("draws")?.arr()?.iter())
            .map(|draw| usize::try_from(draw.num()?).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, String>>()?;
        let rand_len = index(e, "rand_len")?;
        let slots = (draws.iter())
            .map(|&draw| self.draws.get(draw).copied().map(slots_len))
            .sum::<Option<usize>>();
        if Some(rand_len) != slots || !draws.is_sorted() {
            return Err(format!("`{symbol}` has bad `draws`"));
        }
        let kind = match e.get("kind")?.str()? {
            "setup" => EntryKind::Setup(index(e, "index")?),
            "step" => EntryKind::Step {
                step: text(e, "step")?.to_string(),
                index: index(e, "index")?,
            },
            "verify" => EntryKind::Verify,
            other => return Err(format!("`{symbol}` has the unsupported kind `{other}`")),
        };
        let sidecar = &self.parts[symbol].1;
        let manifest = &sidecar.manifest;
        if index(e, "function_index")? != manifest.function_index {
            return Err(format!("the manifests of `{symbol}` disagree"));
        }
        if sidecar.code.has_sites() {
            if sidecar.sent.len() != inbox.len() {
                return Err(format!(
                    "the manifests of `{symbol}` disagree on the messages it receives"
                ));
            }
            let received = inbox.iter().map(|slot| slot.message);
            self.sent.extend(received.zip(sidecar.sent.iter().copied()));
        }
        let takes_state = flag(e, "takes_state")?;
        let taken = [
            takes_state.then_some(role.state_len),
            Some(inbox_len).filter(|&len| len > 0),
            Some(rand_len).filter(|&len| len > 0),
        ];
        let returned = if kind == EntryKind::Verify {
            Some(0)
        } else {
            role.state_len.checked_add(outbox_len)
        };
        if !arg_lens(manifest).eq(taken.into_iter().flatten().map(|len| Some(len as u64)))
            || result_len(manifest) != returned.map(|len| len as u64)
        {
            return Err(format!(
                "the manifests of `{symbol}` disagree on the bytes it takes or returns"
            ));
        }
        Ok(Entry {
            symbol: symbol.to_string(),
            kind,
            takes_state,
            inbox,
            inbox_len,
            outbox,
            outbox_len,
            draws,
            on_demand: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use milkybar_lang::preview;

    use super::*;
    use crate::exec::{ArtifactSidecar, sidecar_json};

    fn draft<'a>(sources: &'a SourceMap, profile: &'a Profile) -> Draft<'a> {
        let (_, root, text) = sources.files().next().unwrap();
        let loaded = preview::check(root, |_| Some(text.to_string()));
        let program = loaded.checked.unwrap().program;
        let lowered = milkybar_lower::lower_program(&program, "f", profile).unwrap();
        let (shared, map) =
            ArtifactSidecar::with_site_map(sources, lowered.sites(), &lowered.rejection_tags, []);
        let sidecar = sidecar_json(&shared, &lowered.manifest, root, &[]);
        let payload = |path: &str, kind, bytes| Payload {
            path: path.into(),
            kind,
            bytes,
        };
        Draft {
            entry: "f",
            kind: Kind::Function,
            profile,
            contracts: false,
            sources,
            files: vec![
                payload("f.mbvm", BYTECODE, lowered.bytes),
                payload("f.mbvm.manifest.json", ENTRY_MANIFEST, sidecar.into_bytes()),
                payload("f.mbvm.map.json", SOURCE_MAP, map.into_bytes()),
            ],
            manifest: "f.mbvm.manifest.json".into(),
        }
    }

    fn root(body: &str) -> SourceMap {
        let mut sources = SourceMap::default();
        let text = format!("fn f(x: bool) -> bool {{ return {body}; }}");
        sources.add("root.mb", text);
        sources
    }

    #[test]
    fn a_failure_after_the_first_artifact_keeps_the_selected_build() {
        let out = std::env::temp_dir().join(format!("milkybar-publish-{}", std::process::id()));
        let profile = Profile::default_profile();
        let (first, second) = (root("x"), root("!x"));
        let published = draft(&first, &profile).publish(&out).unwrap();
        let home = out.join("f");
        let listing = || {
            let mut names: Vec<_> = [home.clone(), home.join(BUILDS)]
                .iter()
                .flat_map(|dir| fs::read_dir(dir).unwrap())
                .map(|entry| entry.unwrap().path())
                .collect();
            names.sort();
            names
        };
        let before = listing();

        let sabotage: [fn(&mut Draft); 3] = [
            |draft| draft.files[1].path = draft.files[0].path.clone(),
            |draft| draft.files[1].path = "missing/directory".into(),
            |draft| draft.files[0].bytes[0] ^= 1,
        ];
        for break_draft in sabotage {
            let mut broken = draft(&second, &profile);
            break_draft(&mut broken);
            assert!(broken.publish(&out).is_err());
            assert_eq!(listing(), before);
            assert_eq!(selected(&home), Ok(Some(published.clone())));
            assert!(open(&home).is_ok());
        }

        let abandoned = staging_directory(&home, "build").unwrap();
        fs::write(abandoned.join(SELECTED), "partial").unwrap();
        assert!(open(&home).is_ok());
        let replaced = draft(&second, &profile).publish(&out).unwrap();
        assert_ne!(replaced, published);
        assert_eq!(selected(&home), Ok(Some(replaced)));
        assert!(abandoned.exists() && load(&published).is_ok());
        fs::remove_dir_all(out).unwrap();
    }
}
