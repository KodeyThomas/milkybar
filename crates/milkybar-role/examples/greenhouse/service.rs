use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use milkybar_role::{Build, Message, Role, State};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub struct Store(PathBuf);

impl Store {
    pub fn at(path: &Path) -> Self {
        Self(path.to_path_buf())
    }

    pub fn load(&self, role: &Role) -> Result<State> {
        Ok(role.restore(&fs::read(&self.0)?)?)
    }

    pub fn save(&self, state: &[u8]) -> io::Result<()> {
        let next = PathBuf::from(format!("{}.next", self.0.display()));
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&next)?;
        file.write_all(state)?;
        file.sync_all()?;
        fs::rename(&next, &self.0)?;
        #[cfg(unix)]
        {
            let dir = self.0.parent().filter(|dir| *dir != Path::new(""));
            File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
        }
        Ok(())
    }
}

pub fn random(buffer: &mut [u8]) -> std::result::Result<(), String> {
    let source = File::open("/dev/urandom");
    (source.and_then(|mut source| source.read_exact(buffer))).map_err(|e| e.to_string())
}

fn write_frame(connection: &mut impl Write, bytes: &[u8]) -> Result<()> {
    connection.write_all(&u32::try_from(bytes.len())?.to_be_bytes())?;
    Ok(connection.write_all(bytes)?)
}

fn read_frame(connection: &mut impl Read, most: usize) -> Result<Vec<u8>> {
    let mut len = [0; 4];
    connection.read_exact(&mut len)?;
    let len = usize::try_from(u32::from_be_bytes(len))?;
    if len > most {
        return Err(format!("a message of {len} bytes is too long").into());
    }
    let mut bytes = vec![0; len];
    connection.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn set_up(
    state: &mut State,
    store: &Store,
    received: &mut Vec<Message>,
    random: &mut impl FnMut(&mut [u8]) -> std::result::Result<(), String>,
) -> Result<Vec<Message>> {
    let mut sent = Vec::new();
    while let Some(entry) = state.next_entry().filter(|entry| entry.step.is_none()) {
        let messages: Vec<_> = received.drain(..entry.receives.len()).collect();
        let step = state.run(&messages, &mut *random)?;
        sent.extend(step.commit(|bytes| store.save(bytes))?);
    }
    Ok(sent)
}

/// Runs the setup of both roles in one trusted place, since it carries their shared key.
pub fn provision(
    build: &Build,
    sensor: &Store,
    display: &Store,
    mut random: impl FnMut(&mut [u8]) -> std::result::Result<(), String>,
) -> Result<()> {
    let mut start = |role, store, mut received| {
        set_up(
            &mut build.role(role)?.start(),
            store,
            &mut received,
            &mut random,
        )
    };
    let shared = start("Sensor", sensor, Vec::new())?;
    start("Display", display, shared)?;
    Ok(())
}

pub fn report(build: &Build, store: &Store, connection: &mut impl Write) -> Result<()> {
    let mut state = store.load(&build.role("Sensor")?)?;
    state.next_session()?;
    let step = state.run(&[], random)?;
    for message in step.commit(|bytes| store.save(bytes))? {
        write_frame(connection, &message.bytes)?;
    }
    Ok(())
}

pub struct Greenhouse {
    display: Role,
    store: Store,
}

impl Greenhouse {
    pub fn new(build: &Build, store: Store) -> Result<Self> {
        let display = build.role("Display")?;
        store.load(&display)?;
        Ok(Self { display, store })
    }

    /// Takes one reading and gives its tenths of a degree if the role accepts it.
    pub fn receive(&self, connection: &mut impl Read) -> Result<i16> {
        let mut state = self.store.load(&self.display)?;
        state.next_session()?;
        let mut tenths = None;
        while let Some(entry) = state.next_entry() {
            let mut messages = Vec::new();
            for expected in entry.receives {
                let bytes = read_frame(connection, *expected.len.end())?;
                messages.push(expected.with_bytes(bytes));
            }
            match state.run(&messages, random) {
                Ok(step) => {
                    step.commit(|bytes| self.store.save(bytes))?;
                }
                Err(error) => {
                    self.store.save(&state.to_bytes())?;
                    return Err(error.into());
                }
            }
            let reading = messages.iter().find(|message| message.name == "reading");
            tenths = tenths.or(reading.and_then(|reading| reading.bytes.last_chunk().copied()));
        }
        Ok(i16::from_be_bytes(
            tenths.ok_or("the session had no reading")?,
        ))
    }
}
