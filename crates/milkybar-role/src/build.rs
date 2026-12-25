use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use milkybar_host::build::{self, Bundle, Kind};
use milkybar_proto as proto;

use crate::state::Progress;
use crate::{Error, State};

/// A build that passed every check. A clone shares it.
#[derive(Clone)]
pub struct Build(Arc<Bundle>);

impl fmt::Debug for Build {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Build")
            .field("id", &self.id())
            .field("protocol", &self.protocol())
            .finish()
    }
}

impl Build {
    /// Reads the directory that `milkybar build` wrote, `DIR/PROTOCOL` or one build below it.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, Error> {
        Self::accept(build::open(dir.as_ref())?)
    }

    /// Reads the files of one build, each with its path relative to `build.json`.
    pub fn from_files(files: &HashMap<String, Vec<u8>>) -> Result<Self, Error> {
        let file = |path: &str| {
            let bytes = files.get(path).cloned();
            bytes.ok_or_else(|| format!("`{path}` is missing"))
        };
        Self::accept(build::read(&file)?)
    }

    fn accept(bundle: Bundle) -> Result<Self, Error> {
        if bundle.kind == Kind::Function {
            let reason = format!("`{}` is a function and has no role", bundle.entry);
            return Err(Error::Unsupported(reason));
        }
        if bundle.machine.is_some() {
            let reason = format!(
                "`{}` has handlers, and only a protocol with steps can run here",
                bundle.entry
            );
            return Err(Error::Unsupported(reason));
        }
        Ok(Self(Arc::new(bundle)))
    }

    /// Refuses every build but the one with this name, which `milkybar build` prints.
    pub fn expect_id(self, id: &str) -> Result<Self, Error> {
        if self.id() == id {
            return Ok(self);
        }
        Err(Error::OtherBuild {
            expected: id.to_string(),
            found: self.id().to_string(),
        })
    }

    /// The SHA-256 digest of `build.json`, which has the digest of every other file.
    pub fn id(&self) -> &str {
        &self.0.id
    }

    pub fn protocol(&self) -> &str {
        &self.0.entry
    }

    pub fn roles(&self) -> impl Iterator<Item = &str> {
        self.0.roles.iter().map(|role| role.name.as_str())
    }

    /// Whether the protocol has a `verify` block over all roles, which one role cannot run.
    pub fn has_joint_verification(&self) -> bool {
        self.0.global_verify.is_some()
    }

    pub fn role(&self, name: &str) -> Result<Role, Error> {
        let index = self.roles().position(|role| role == name);
        let index = index.ok_or_else(|| Error::UnknownRole(name.to_string()))?;
        Ok(Role {
            build: self.clone(),
            index,
        })
    }
}

/// One role of a build. It holds no state.
#[derive(Clone)]
pub struct Role {
    build: Build,
    index: usize,
}

impl fmt::Debug for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Role")
            .field("build", &self.build)
            .field("name", &self.name())
            .finish()
    }
}

impl Role {
    pub fn name(&self) -> &str {
        &self.layout().name
    }

    pub fn build(&self) -> &Build {
        &self.build
    }

    /// A new role before its setup.
    pub fn start(&self) -> State {
        State::new(self.clone(), Progress::default())
    }

    /// The state that [`State::to_bytes`] or [`Step::commit`](crate::Step::commit) gave.
    pub fn restore(&self, bytes: &[u8]) -> Result<State, Error> {
        let progress = Progress::read(self, bytes)?;
        Ok(State::new(self.clone(), progress))
    }

    pub(crate) fn bundle(&self) -> &Bundle {
        &self.build.0
    }

    pub(crate) fn layout(&self) -> &proto::Role {
        &self.bundle().roles[self.index]
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &proto::Entry> {
        self.of_role(&self.bundle().calls)
    }

    pub(crate) fn setup_len(&self) -> usize {
        let schedule = self.bundle().schedule();
        self.of_role(schedule.setup_and_steps().0).count()
    }

    fn of_role<'a>(&'a self, calls: &'a [proto::Call]) -> impl Iterator<Item = &'a proto::Entry> {
        let calls = calls.iter().filter(|call| call.role == self.index);
        calls.map(|call| &self.layout().entries[call.entry])
    }
}
