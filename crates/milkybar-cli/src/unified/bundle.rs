use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use milkybar_host::build::{
    BUILDS, FORMAT, GAS_SCHEDULE, ISA, Kind, LANGUAGE, MANIFEST, SELECTED, load, load_selected,
    profile_json, selected,
};
use milkybar_host::json::Json;
use milkybar_lang::SourceMap;
use milkybar_lang::module::relative;
use milkybar_proto::manifest::sha256_hex;
use milkybar_vm::Profile;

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

#[cfg(test)]
mod tests {
    use milkybar_host::build::open;
    use milkybar_host::build::{BYTECODE, ENTRY_MANIFEST, SOURCE_MAP};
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
